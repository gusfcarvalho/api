package handler

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/compliance-framework/api/internal/api"
	"github.com/compliance-framework/api/internal/service/effects"
	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"github.com/compliance-framework/api/internal/service/rules"
	"github.com/compliance-framework/api/sdk/types"
	"github.com/google/uuid"
	"github.com/labstack/echo/v5"
	"gorm.io/gorm"
)

// Preview bounds.
const (
	previewPageSize       = 500
	previewMaxSubjects    = 10000
	previewMaxListed      = 100
	previewMaxErrors      = 100
	previewMaxTargets     = 100
	previewMaxDocSubjects = 20
)

type previewCost struct {
	Min uint64 `json:"min"`
	Max uint64 `json:"max"`
}

type previewSubject struct {
	ID       string `json:"id"`
	Title    string `json:"title"`
	Document any    `json:"document" swaggertype:"object"`
}

type previewTarget struct {
	Identity string `json:"identity"`
	// Subjects are the matching subjects (IDs) that resolve to this target.
	Subjects []string `json:"subjects"`
	// Allowed is false when the effector action's schemes or targets reject the identity.
	Allowed bool   `json:"allowed"`
	Error   string `json:"error,omitempty"`
	// Effect is the effect document the effector would get when it activates (subjects
	// entering now, ignoring for and delay; at most 20 subjects).
	Effect *types.Effect `json:"effect,omitempty"`
}

type previewAction struct {
	Index    int                `json:"index"`
	Effector ruleActionEffector `json:"effector"`
	// EffectorStatus is the agent's webhook status: not-set, pending-verify, ready, failing.
	EffectorStatus string `json:"effector-status"`
	// Status is the rule action's status: ok, or degraded when no fresh instance registers it.
	Status  string          `json:"status"`
	Cost    *previewCost    `json:"cost,omitempty"`
	Targets []previewTarget `json:"targets"`
	// TargetsTruncated: more targets than listed.
	TargetsTruncated bool `json:"targets-truncated,omitempty"`
	// NoTarget counts matching subjects whose target expression returned nothing.
	NoTarget int `json:"no-target"`
}

type previewError struct {
	SubjectID string `json:"subject-id"`
	// ActionIndex is the action whose target failed; absent for when.
	ActionIndex *int   `json:"action-index,omitempty"`
	Expression  string `json:"expression"`
	Error       string `json:"error"`
}

type rulePreviewResponse struct {
	// Evaluated is how many subjects were evaluated; Matched how many match now.
	Evaluated int `json:"evaluated"`
	Matched   int `json:"matched"`
	// Truncated: the source has more subjects than a preview evaluates (10000).
	Truncated  bool             `json:"truncated,omitempty"`
	DurationMs int64            `json:"duration-ms"`
	WhenCost   previewCost      `json:"when-cost"`
	Subjects   []previewSubject `json:"subjects"`
	Actions    []previewAction  `json:"actions"`
	Errors     []previewError   `json:"errors"`
	Warnings   []string         `json:"warnings"`
}

// Preview godoc
//
//	@Summary		Preview a rule
//	@Description	Evaluates a rule without saving it: the subjects that match now, the targets each action resolves them to (with the format and allowlist checks applied, and the effect document each target would get), expression costs, each effector's status, evaluation errors and warnings. Validated like a create (422 with field errors); needs type-level read on the source's resource. Evaluates at most 10000 subjects.
//	@Tags			Rules
//	@Accept			json
//	@Produce		json
//	@Param			rule	body		handler.ruleRequest	true	"Rule"
//	@Success		200		{object}	handler.GenericDataResponse[handler.rulePreviewResponse]
//	@Failure		400		{object}	api.Error
//	@Failure		401		{object}	api.Error
//	@Failure		403		{object}	api.Error
//	@Failure		422		{object}	api.Error
//	@Failure		500		{object}	api.Error
//	@Security		OAuth2Password
//	@Router			/rules/preview [post]
func (h *RulesHandler) Preview(ctx *echo.Context) error {
	var req ruleRequest
	if err := ctx.Bind(&req); err != nil {
		return ctx.JSON(http.StatusBadRequest, api.NewError(err))
	}
	fe := fieldErrors{}
	trigger, ok := h.validateTrigger(req.Trigger, fe)
	if ok && !h.canReadSource(ctx, trigger.source) {
		return forbiddenSource(ctx, trigger.source)
	}
	var validated []*validatedAction
	for i, a := range req.Actions {
		if v := h.validateAction(ctx.Request().Context(), fmt.Sprintf("actions[%d].", i), a, effectors.RuleKindState, fe); v != nil {
			validated = append(validated, v)
		}
	}
	if len(fe) > 0 {
		return unprocessable(ctx, fe)
	}

	reqCtx := ctx.Request().Context()
	start := time.Now()
	now := h.now()
	rule := effectors.Rule{ID: uuid.Nil, Name: req.Name, Source: trigger.source.Name, Kind: effectors.RuleKindState, WhenExpr: trigger.when, ForSeconds: trigger.forSeconds}

	plans := make([]rules.ActionPlan, len(validated))
	resp := rulePreviewResponse{
		WhenCost: previewCost{Min: trigger.compiled.Cost.Min, Max: trigger.compiled.Cost.Max},
		Subjects: []previewSubject{},
		Actions:  make([]previewAction, len(validated)),
		Errors:   []previewError{},
		Warnings: append([]string{}, trigger.warnings...),
	}
	for i, v := range validated {
		plans[i] = rules.ActionPlan{Action: v.action, Target: v.target}
		if v.registered != nil {
			plans[i].Registered = &v.registered.Action
		}
		resp.Warnings = append(resp.Warnings, v.warnings...)
		pa := previewAction{
			Index:          i,
			Effector:       ruleActionEffector{Agent: v.agent.ID.String(), AgentName: v.agent.Name, Action: v.action.EffectorAction},
			EffectorStatus: h.effectorStatus(reqCtx, *v.agent.ID),
			Status:         v.action.Status,
			Targets:        []previewTarget{},
		}
		if v.target != nil {
			pa.Cost = &previewCost{Min: v.target.Cost.Min, Max: v.target.Cost.Max}
		}
		if pa.EffectorStatus != effectors.AgentEffectorReady {
			resp.Warnings = append(resp.Warnings, fmt.Sprintf("actions[%d].effector: %s's webhook is %s; effects wait until it's ready", i, v.agent.Name, pa.EffectorStatus))
		}
		resp.Actions[i] = pa
	}

	// Per action: target identity -> matching subjects, and the rejected ones.
	type targetAgg struct {
		subjects []string
		reason   string
	}
	byTarget := make([]map[string]*targetAgg, len(plans))
	for i := range byTarget {
		byTarget[i] = map[string]*targetAgg{}
	}
	docs := map[string]*rules.EvidenceSubject{}

	after := uuid.Nil
	for {
		page, err := rules.EvidenceStreamPage(reqCtx, h.db, after, previewPageSize)
		if err != nil {
			return h.internalError(ctx, "preview: list subjects", err)
		}
		if len(page) == 0 {
			break
		}
		after = page[len(page)-1]
		subjects, err := rules.EvidenceSubjects(reqCtx, h.db, page)
		if err != nil {
			return h.internalError(ctx, "preview: build subjects", err)
		}
		for _, id := range page {
			doc := subjects[id]
			if doc == nil {
				continue
			}
			if resp.Evaluated >= previewMaxSubjects {
				resp.Truncated = true
				break
			}
			resp.Evaluated++
			res := rules.EvaluateSubject(trigger.compiled, plans, doc, now)
			if res.WhenErr != nil {
				resp.addError(doc.ID, nil, trigger.when, res.WhenErr)
				continue
			}
			if !res.Matched {
				continue
			}
			resp.Matched++
			docs[doc.ID] = doc
			if len(resp.Subjects) < previewMaxListed {
				resp.Subjects = append(resp.Subjects, previewSubject{ID: doc.ID, Title: doc.Title, Document: doc})
			}
			for i, ar := range res.Actions {
				if ar.Err != nil {
					idx := i
					resp.addError(doc.ID, &idx, strPtrValue(plans[i].Action.TargetExpr), ar.Err)
				}
				if len(ar.Targets) == 0 && len(ar.Invalid) == 0 {
					resp.Actions[i].NoTarget++
				}
				for _, t := range ar.Targets {
					agg := byTarget[i][t]
					if agg == nil {
						agg = &targetAgg{}
						byTarget[i][t] = agg
					}
					agg.subjects = append(agg.subjects, doc.ID)
				}
				for _, inv := range ar.Invalid {
					agg := byTarget[i][inv.Identity]
					if agg == nil {
						agg = &targetAgg{reason: inv.Reason}
						byTarget[i][inv.Identity] = agg
					}
					agg.subjects = append(agg.subjects, doc.ID)
				}
			}
		}
		if len(page) < previewPageSize || resp.Truncated {
			break
		}
	}

	for i, plan := range plans {
		identities := make([]string, 0, len(byTarget[i]))
		for identity := range byTarget[i] {
			identities = append(identities, identity)
		}
		sort.Strings(identities)
		if len(identities) > previewMaxTargets {
			identities = identities[:previewMaxTargets]
			resp.Actions[i].TargetsTruncated = true
		}
		effectType := ""
		if plan.Registered != nil {
			effectType = plan.Registered.Effect
		}
		for _, identity := range identities {
			agg := byTarget[i][identity]
			t := previewTarget{Identity: identity, Subjects: agg.subjects, Allowed: agg.reason == "", Error: agg.reason}
			if t.Allowed {
				doc := previewEffect(rule, plan.Action, identity, effectType, agg.subjects, docs, now, h.webBaseURL())
				t.Effect = &doc
			}
			resp.Actions[i].Targets = append(resp.Actions[i].Targets, t)
		}
		if resp.Actions[i].NoTarget > 0 {
			resp.Warnings = append(resp.Warnings, fmt.Sprintf("actions[%d].target: returned nothing for %d matching subjects", i, resp.Actions[i].NoTarget))
		}
	}
	resp.DurationMs = time.Since(start).Milliseconds()
	return ctx.JSON(http.StatusOK, GenericDataResponse[rulePreviewResponse]{Data: resp})
}

func (r *rulePreviewResponse) addError(subjectID string, actionIndex *int, expr string, err error) {
	if len(r.Errors) >= previewMaxErrors {
		return
	}
	r.Errors = append(r.Errors, previewError{SubjectID: subjectID, ActionIndex: actionIndex, Expression: expr, Error: err.Error()})
}

// previewEffect is the document a new effect for the target would carry on activation.
func previewEffect(rule effectors.Rule, action effectors.RuleAction, identity, effectType string, subjectIDs []string, docs map[string]*rules.EvidenceSubject, now time.Time, webBaseURL string) types.Effect {
	in := effects.DocumentInput{
		Effect: effectors.Effect{
			RuleID: rule.ID, RuleActionID: action.ID, AgentID: action.AgentID, EffectorAction: action.EffectorAction,
			TargetIdentity: identity, State: effectors.EffectStateActive, Generation: 1,
			Transition: effects.TransitionActivated, ActiveSince: &now,
		},
		Rule:       rule,
		EffectType: effectType,
	}
	in.Params, _ = effectors.DecodeParams(action.Params)
	for i, id := range subjectIDs {
		if i >= previewMaxDocSubjects {
			break
		}
		doc := docs[id]
		raw, _ := doc.Document()
		in.Subjects = append(in.Subjects, effects.SubjectEntry{ID: id, Title: doc.Title, MatchedSince: &now, EnteredAt: &now, Document: raw})
		in.Entered = append(in.Entered, id)
	}
	in.WebBaseURL = webBaseURL
	return effects.Document(in)
}

func (h *RulesHandler) webBaseURL() string {
	if h.config == nil {
		return ""
	}
	return strings.TrimRight(h.config.WebBaseURL, "/")
}

// effectorStatus is an agent's webhook status, not-set when it has none.
func (h *RulesHandler) effectorStatus(ctx context.Context, agentID uuid.UUID) string {
	var row effectors.AgentEffector
	err := h.db.WithContext(ctx).First(&row, "agent_id = ?", agentID).Error
	switch {
	case errors.Is(err, gorm.ErrRecordNotFound):
		return effectors.AgentEffectorNotSet
	case err != nil:
		h.sugar.Warnw("Failed to load agent effector", "error", err)
		return effectors.AgentEffectorNotSet
	}
	return row.Status
}
