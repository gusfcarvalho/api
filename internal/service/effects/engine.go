package effects

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"github.com/compliance-framework/api/internal/service/rules"
	"github.com/google/uuid"
	"go.uber.org/zap"
	"gorm.io/datatypes"
	"gorm.io/gorm"
)

// backfillPageSize is how many subjects a backfill loads at a time.
const backfillPageSize = 500

// Engine evaluates rules against subjects and drives their effects. It implements
// rules.Lifecycle for rule and rule action changes.
type Engine struct {
	db         *gorm.DB
	env        *rules.Env
	scheduler  Scheduler
	logger     *zap.SugaredLogger
	staleAfter time.Duration
	now        func() time.Time
}

// NewEngine builds the engine. scheduler enqueues its jobs (River in production).
func NewEngine(db *gorm.DB, env *rules.Env, scheduler Scheduler, staleAfter time.Duration, logger *zap.SugaredLogger) *Engine {
	if logger == nil {
		logger = zap.NewNop().Sugar()
	}
	return &Engine{db: db, env: env, scheduler: scheduler, logger: logger, staleAfter: staleAfter, now: time.Now}
}

// WithClock sets the engine's clock (tests).
func (e *Engine) WithClock(now func() time.Time) *Engine {
	e.now = now
	return e
}

// subjectLock serializes evaluations of one subject across rules, jobs and replicas, for
// the rest of the transaction.
func subjectLock(tx *gorm.DB, source string, subjectID uuid.UUID) error {
	return tx.Exec(`SELECT pg_advisory_xact_lock(hashtextextended(?, 0))`, "rules-subject:"+source+":"+subjectID.String()).Error
}

// EvaluateSubject evaluates every enabled rule of the source against one subject (the
// rules.evaluate-subject job), in one transaction.
func (e *Engine) EvaluateSubject(ctx context.Context, source string, subjectID uuid.UUID) error {
	out := &Outcome{}
	err := e.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var list []effectors.Rule
		if err := tx.Preload("Actions", func(db *gorm.DB) *gorm.DB { return db.Order("id") }).
			Where("source = ? AND enabled", source).Order("id").Find(&list).Error; err != nil {
			return fmt.Errorf("load rules: %w", err)
		}
		if len(list) == 0 {
			return nil
		}
		if err := subjectLock(tx, source, subjectID); err != nil {
			return err
		}
		doc, err := rules.EvidenceSubjectFor(ctx, tx, subjectID)
		if err != nil {
			return err
		}
		ev := newEvaluator(e, tx, out)
		for i := range list {
			if err := ev.ruleSubject(&list[i], list[i].Actions, subjectID, doc); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	return out.Flush(ctx, e.scheduler)
}

// Backfill evaluates one rule, or one of its actions, against every subject of its source
// (the rules.backfill job). Each subject gets its own transaction.
func (e *Engine) Backfill(ctx context.Context, ruleID uuid.UUID, actionID *uuid.UUID) error {
	var rule effectors.Rule
	err := e.db.WithContext(ctx).Preload("Actions", func(db *gorm.DB) *gorm.DB { return db.Order("id") }).
		First(&rule, "id = ?", ruleID).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil // deleted since
	}
	if err != nil {
		return fmt.Errorf("load rule: %w", err)
	}
	if !rule.Enabled || rule.Source != effectors.SourceEvidence {
		return nil
	}
	actions := rule.Actions
	if actionID != nil {
		actions = nil
		for _, a := range rule.Actions {
			if a.ID == *actionID {
				actions = append(actions, a)
			}
		}
		if len(actions) == 0 {
			return nil
		}
	}

	after := uuid.Nil
	for {
		page, err := rules.EvidenceStreamPage(ctx, e.db, after, backfillPageSize)
		if err != nil {
			return err
		}
		for _, subjectID := range page {
			if err := e.backfillSubject(ctx, &rule, actions, subjectID); err != nil {
				return err
			}
		}
		if len(page) < backfillPageSize {
			return nil
		}
		after = page[len(page)-1]
	}
}

func (e *Engine) backfillSubject(ctx context.Context, rule *effectors.Rule, actions []effectors.RuleAction, subjectID uuid.UUID) error {
	out := &Outcome{}
	err := e.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := subjectLock(tx, rule.Source, subjectID); err != nil {
			return err
		}
		// The rule may have been disabled or deleted while the backfill ran.
		var current effectors.Rule
		if err := tx.Select("id", "enabled", "when_expr", "for_seconds").First(&current, "id = ?", rule.ID).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return nil
			}
			return err
		}
		if !current.Enabled {
			return nil
		}
		rule.WhenExpr, rule.ForSeconds = current.WhenExpr, current.ForSeconds
		doc, err := rules.EvidenceSubjectFor(ctx, tx, subjectID)
		if err != nil {
			return err
		}
		return newEvaluator(e, tx, out).ruleSubject(rule, actions, subjectID, doc)
	})
	if err != nil {
		return err
	}
	return out.Flush(ctx, e.scheduler)
}

// Tick re-runs the state machine for one effect at its scheduled time (effects.tick).
func (e *Engine) Tick(ctx context.Context, effectID uuid.UUID) error {
	out := &Outcome{}
	err := e.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		m := NewMachine(tx, e.now(), out)
		effect, err := m.LockEffect(effectID)
		if err != nil || effect == nil {
			return err
		}
		var action effectors.RuleAction
		if err := tx.First(&action, "id = ?", effect.RuleActionID).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return nil // deleted: its effects were cleared
			}
			return err
		}
		if action.AgentID != effect.AgentID || action.EffectorAction != effect.EffectorAction {
			return nil // repointed: this effect was cleared as removed
		}
		var rule effectors.Rule
		if err := tx.First(&rule, "id = ?", effect.RuleID).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return nil
			}
			return err
		}
		if !rule.Enabled {
			return nil
		}
		return m.Settle(effect, &rule, &action, nil)
	})
	if err != nil {
		return err
	}
	return out.Flush(ctx, e.scheduler)
}

// Apply implements rules.Lifecycle: it applies a rule or rule action change to effects
// inside the transaction that saved it, and returns the jobs to enqueue once it commits.
func (e *Engine) Apply(_ context.Context, tx *gorm.DB, change rules.Change) (rules.AfterCommit, error) {
	out := &Outcome{}
	m := NewMachine(tx, e.now(), out)
	rule := change.Rule
	switch change.Kind {
	case rules.RuleCreated, rules.RuleTriggerChanged, rules.RuleEnabled:
		out.Backfills = append(out.Backfills, BackfillRequest{RuleID: rule.ID})
	case rules.RuleDisabled, rules.RuleDeleted:
		transition := TransitionDisabled
		if change.Kind == rules.RuleDeleted {
			transition = TransitionRemoved
		}
		var ids []uuid.UUID
		if err := tx.Model(&effectors.Effect{}).Where("rule_id = ?", rule.ID).Order("rule_action_id, id").Pluck("id", &ids).Error; err != nil {
			return nil, err
		}
		if err := m.Clear(ids, transition); err != nil {
			return nil, err
		}
		if err := tx.Where("rule_id = ?", rule.ID).Delete(&effectors.RuleSubjectMatch{}).Error; err != nil {
			return nil, err
		}
	case rules.ActionCreated, rules.ActionChanged:
		id := change.Action.ID
		out.Backfills = append(out.Backfills, BackfillRequest{RuleID: rule.ID, ActionID: &id})
	case rules.ActionRepointed:
		// The old agent's effects are removed; the action starts from scratch on the new one.
		var ids []uuid.UUID
		if err := tx.Model(&effectors.Effect{}).
			Where("rule_action_id = ? AND (agent_id <> ? OR effector_action <> ?)", change.Action.ID, change.Action.AgentID, change.Action.EffectorAction).
			Order("id").Pluck("id", &ids).Error; err != nil {
			return nil, err
		}
		if err := m.Clear(ids, TransitionRemoved); err != nil {
			return nil, err
		}
		if rule.Enabled {
			id := change.Action.ID
			out.Backfills = append(out.Backfills, BackfillRequest{RuleID: rule.ID, ActionID: &id})
		}
	case rules.ActionDeleted:
		var ids []uuid.UUID
		if err := tx.Model(&effectors.Effect{}).Where("rule_action_id = ?", change.Action.ID).Order("id").Pluck("id", &ids).Error; err != nil {
			return nil, err
		}
		if err := m.Clear(ids, TransitionRemoved); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("unknown rule change %q", change.Kind)
	}
	return func(ctx context.Context) error { return out.Flush(ctx, e.scheduler) }, nil
}

// evaluator evaluates rules against subjects inside one transaction, caching compiled
// expressions and registered effector actions.
type evaluator struct {
	e          *Engine
	tx         *gorm.DB
	m          *Machine
	now        time.Time
	registered map[string]*effectors.EffectorAction
}

func newEvaluator(e *Engine, tx *gorm.DB, out *Outcome) *evaluator {
	now := e.now()
	return &evaluator{e: e, tx: tx, m: NewMachine(tx, now, out), now: now.UTC(), registered: map[string]*effectors.EffectorAction{}}
}

func (ev *evaluator) registeredAction(a *effectors.RuleAction) (*effectors.EffectorAction, error) {
	key := a.AgentID.String() + "/" + a.EffectorAction
	if r, ok := ev.registered[key]; ok {
		return r, nil
	}
	found, err := rules.LookupEffectorAction(context.Background(), ev.tx, a.AgentID, a.EffectorAction, ev.e.staleAfter, ev.now)
	if err != nil {
		return nil, err
	}
	var r *effectors.EffectorAction
	if found != nil {
		r = &found.Action
	}
	ev.registered[key] = r
	return r, nil
}

// ruleSubject evaluates one rule (restricted to actions) against one subject (doc nil: the
// subject is gone) and reconciles each action's effects.
func (ev *evaluator) ruleSubject(rule *effectors.Rule, actions []effectors.RuleAction, subjectID uuid.UUID, doc *rules.EvidenceSubject) error {
	var plans []rules.ActionPlan
	for i := range actions {
		a := &actions[i]
		plan := rules.ActionPlan{Action: *a}
		if a.TargetExpr != nil {
			// A target that no longer compiles resolves nothing (plan.Target stays nil).
			compiled, err := ev.e.env.Compile(rules.ExprTarget, *a.TargetExpr)
			if err != nil {
				if err := rules.RecordError(ev.tx, rule.ID, &a.ID, subjectID, *a.TargetExpr, err, ev.now); err != nil {
					return err
				}
			}
			plan.Target = compiled
		}
		// When the agent doesn't register the action (any more), identities are only
		// checked against the grammar: the action is degraded, and its effects stay put
		// rather than clearing because of a registration change.
		registered, err := ev.registeredAction(a)
		if err != nil {
			return err
		}
		plan.Registered = registered
		plans = append(plans, plan)
	}

	var res rules.SubjectResult
	if doc != nil {
		when, err := ev.e.env.Compile(rules.ExprWhen, rule.WhenExpr)
		if err != nil {
			res.WhenErr = err
		} else {
			res = rules.EvaluateSubject(when, plans, doc, ev.now)
			if res.Matched {
				if err := ev.saveMatch(rule, subjectID, doc, when.UsesNow); err != nil {
					return err
				}
			}
		}
	}
	if res.WhenErr != nil {
		if err := rules.RecordError(ev.tx, rule.ID, nil, subjectID, rule.WhenExpr, res.WhenErr, ev.now); err != nil {
			return err
		}
	}
	var matchedSince time.Time
	if res.Matched {
		var match effectors.RuleSubjectMatch
		if err := ev.tx.First(&match, "rule_id = ? AND subject_id = ?", rule.ID, subjectID).Error; err != nil {
			return fmt.Errorf("load match: %w", err)
		}
		matchedSince = match.MatchedSince
	} else if err := ev.tx.Where("rule_id = ? AND subject_id = ?", rule.ID, subjectID).Delete(&effectors.RuleSubjectMatch{}).Error; err != nil {
		return fmt.Errorf("delete match: %w", err)
	}

	for i, plan := range plans {
		var targets []string
		if res.Matched {
			ar := res.Actions[i]
			if ar.Err != nil {
				if err := rules.RecordError(ev.tx, rule.ID, &plan.Action.ID, subjectID, strValue(plan.Action.TargetExpr), ar.Err, ev.now); err != nil {
					return err
				}
			}
			for _, inv := range ar.Invalid {
				if err := rules.RecordError(ev.tx, rule.ID, &plan.Action.ID, subjectID, targetExprOrIdentity(plan.Action), errors.New(inv.Reason), ev.now); err != nil {
					return err
				}
			}
			targets = ar.Targets
		}
		action := plan.Action
		if err := ev.m.ReconcileSubject(rule, &action, subjectID, targets, matchedSince); err != nil {
			return err
		}
	}
	return nil
}

// saveMatch records that the subject matches: matched_since is kept from the first match.
func (ev *evaluator) saveMatch(rule *effectors.Rule, subjectID uuid.UUID, doc *rules.EvidenceSubject, nowDependent bool) error {
	raw, err := doc.Document()
	if err != nil {
		return err
	}
	return ev.tx.Exec(`
		INSERT INTO ccf_rule_subject_matches (rule_id, subject_id, matched_since, document, now_dependent, updated_at)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT (rule_id, subject_id) DO UPDATE SET
			document = EXCLUDED.document, now_dependent = EXCLUDED.now_dependent, updated_at = EXCLUDED.updated_at`,
		rule.ID, subjectID, ev.now, datatypes.JSON(raw), nowDependent, ev.now).Error
}

func strValue(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func targetExprOrIdentity(a effectors.RuleAction) string {
	if a.TargetExpr != nil {
		return *a.TargetExpr
	}
	return strValue(a.TargetIdentity)
}
