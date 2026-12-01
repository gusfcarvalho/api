package effector

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/compliance-framework/api/internal/config"
	"github.com/compliance-framework/api/internal/service/effects"
	"github.com/compliance-framework/api/internal/service/relational/agentcfg"
	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"github.com/compliance-framework/api/internal/service/rules"
	"github.com/compliance-framework/api/pkg/effector/params"
	"github.com/compliance-framework/api/pkg/effector/targets"
	"github.com/compliance-framework/api/sdk/types"
	"github.com/google/uuid"
	"go.uber.org/zap"
	"gorm.io/datatypes"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// Errors of the agent-facing routes.
var (
	// ErrBaseURLMismatch: the registration's base URL differs from the one the admin set, or
	// none is set (409).
	ErrBaseURLMismatch = errors.New("base URL mismatch")
	// ErrEffectNotFound: the effect doesn't exist or the agent doesn't own it (404).
	ErrEffectNotFound = errors.New("effect not found")
	// ErrStaleGeneration: a status report for a generation lower than one already reported
	// (409).
	ErrStaleGeneration = errors.New("a higher generation was already reported")
	// ErrNoActions: the agent has registered no effector actions (403 on the effects routes).
	ErrNoActions = errors.New("the agent has not registered effector actions")
)

// DefaultEffectsPageSize is the page size of GET /api/agent/effects.
const DefaultEffectsPageSize = 100

// Service implements the agent-facing effector routes and the admin's effector settings.
type Service struct {
	db            *gorm.DB
	signer        *Signer
	jobs          Jobs
	instances     *agentcfg.Service
	staleAfter    time.Duration
	allowInsecure bool
	webBaseURL    string
	logger        *zap.SugaredLogger
	now           func() time.Time
}

// NewService builds the service. signer may be nil (effectors off: no delivery keys); jobs
// may be nil (verification and deliveries aren't enqueued).
func NewService(db *gorm.DB, cfg *config.Config, signer *Signer, jobs Jobs, instances *agentcfg.Service, logger *zap.SugaredLogger) *Service {
	if logger == nil {
		logger = zap.NewNop().Sugar()
	}
	s := &Service{db: db, signer: signer, jobs: jobs, instances: instances, logger: logger, now: time.Now}
	s.staleAfter = config.DefaultAgentsConfig().InstanceStaleAfter
	if cfg != nil {
		if cfg.Agents != nil && cfg.Agents.InstanceStaleAfter > 0 {
			s.staleAfter = cfg.Agents.InstanceStaleAfter
		}
		if cfg.Effector != nil {
			s.allowInsecure = cfg.Effector.AllowInsecureWebhooks
		}
		s.webBaseURL = strings.TrimRight(cfg.WebBaseURL, "/")
	}
	return s
}

// WithClock sets the clock (tests).
func (s *Service) WithClock(now func() time.Time) *Service {
	s.now = now
	return s
}

// Jobs returns the job enqueuer, or nil.
func (s *Service) Jobs() Jobs { return s.jobs }

// DeliveryKeys are the public delivery keys (empty when effectors are off).
func (s *Service) DeliveryKeys() []types.DeliveryKey {
	return s.signer.DeliveryKeys()
}

func (s *Service) enqueueVerify(ctx context.Context, agentID uuid.UUID) {
	if s.jobs == nil {
		return
	}
	if err := s.jobs.EnqueueEffectorVerify(ctx, agentID); err != nil {
		s.logger.Warnw("Failed to enqueue effector verification", "agent_id", agentID, "error", err)
	}
}

// needsVerify reports whether an agent effector should be (re)verified: it's pending, or
// was verified with another key than the current one.
func (s *Service) needsVerify(ae *effectors.AgentEffector) bool {
	if ae == nil || ae.BaseURL == "" || s.signer == nil {
		return false
	}
	if ae.Status == effectors.AgentEffectorPendingVerify {
		return true
	}
	return ae.Status != effectors.AgentEffectorNotSet && (ae.VerifiedKid == nil || *ae.VerifiedKid != s.signer.CurrentKid())
}

func (s *Service) agentEffector(ctx context.Context, db *gorm.DB, agentID uuid.UUID) (*effectors.AgentEffector, error) {
	var ae effectors.AgentEffector
	err := db.WithContext(ctx).First(&ae, "agent_id = ?", agentID).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &ae, nil
}

// bodyDigest is the registration body's digest: the same body gets the same revision.
func bodyDigest(reg types.EffectorRegistration) (string, error) {
	raw, err := json.Marshal(reg)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// Register stores an instance's effector registration
// (PUT /api/agent/instances/{instanceId}/effector). It validates the body (a
// *ValidationError), upserts the agent instance (agentcfg.ErrInstanceLimit at the cap), stores
// the instance's actions, re-checks the agent's rule actions, and compares the base URL with
// the admin's: on a mismatch the actions stay stored and ErrBaseURLMismatch is returned. While
// the agent's effector is pending verification it enqueues effector.verify.
func (s *Service) Register(ctx context.Context, agentID uuid.UUID, credentialID *uuid.UUID, instanceID uuid.UUID, reg types.EffectorRegistration) (*types.EffectorRegistrationResult, error) {
	if err := ValidateRegistration(reg); err != nil {
		return nil, err
	}
	var normalized string
	if reg.BaseURL != "" {
		n, err := targets.NormalizeBaseURL(reg.BaseURL)
		if err != nil {
			return nil, &ValidationError{Fields: map[string]any{"base-url": err.Error()}}
		}
		normalized = n
	}
	digest, err := bodyDigest(reg)
	if err != nil {
		return nil, err
	}
	if s.instances != nil {
		if err := s.instances.TouchFromEffectorRegistration(ctx, agentID, credentialID, instanceID); err != nil {
			return nil, err
		}
	}

	now := s.now().UTC()
	var revision int64
	err = s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var inst effectors.AgentEffectorInstance
		err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&inst, "agent_id = ? AND instance_id = ?", agentID, instanceID).Error
		switch {
		case errors.Is(err, gorm.ErrRecordNotFound):
			revision = 1
			inst = effectors.AgentEffectorInstance{AgentID: agentID, InstanceID: instanceID, Revision: 1, BodyDigest: digest, Version: reg.Version, RegisteredAt: now}
			if err := tx.Create(&inst).Error; err != nil {
				return err
			}
		case err != nil:
			return err
		default:
			revision = inst.Revision
			if inst.BodyDigest != digest {
				revision++
			}
			if err := tx.Model(&effectors.AgentEffectorInstance{}).Where("agent_id = ? AND instance_id = ?", agentID, instanceID).
				Updates(map[string]any{"revision": revision, "body_digest": digest, "version": reg.Version, "registered_at": now}).Error; err != nil {
				return err
			}
		}
		if err := tx.Where("agent_id = ? AND instance_id = ?", agentID, instanceID).Delete(&effectors.EffectorAction{}).Error; err != nil {
			return err
		}
		rows := make([]effectors.EffectorAction, 0, len(reg.Actions))
		for _, a := range reg.Actions {
			schema, defaults, locked, err := encodeActionParams(a.Params)
			if err != nil {
				return err
			}
			rows = append(rows, effectors.EffectorAction{
				ParamsSchema: schema, ParamsDefaults: defaults, ParamsLocked: locked,
				AgentID: agentID, InstanceID: instanceID, Name: a.Name, Plugin: a.Plugin, Effect: a.Effect,
				RuleKinds:          datatypes.NewJSONSlice(nonNilSlice(a.RuleKinds)),
				Targets:            datatypes.NewJSONType(types.EffectorActionTargets{Include: nonNilSlice(a.Targets.Include), Exclude: nonNilSlice(a.Targets.Exclude)}),
				TargetSchemes:      datatypes.NewJSONSlice(nonNilSlice(a.TargetSchemes)),
				OnClear:            a.OnClear,
				Description:        a.Description,
				PublishTargets:     a.PublishTargets,
				SupportsExceptions: a.SupportsExceptions,
				Observations:       datatypes.NewJSONSlice(nonNilSlice(a.Observations)),
			})
		}
		if len(rows) > 0 {
			if err := tx.Create(&rows).Error; err != nil {
				return err
			}
		}
		return s.RecheckRuleActions(ctx, tx, agentID)
	})
	if err != nil {
		return nil, err
	}

	ae, err := s.agentEffector(ctx, s.db, agentID)
	if err != nil {
		return nil, err
	}
	switch {
	case ae == nil || ae.BaseURL == "":
		return nil, fmt.Errorf("%w: no base URL is set for this agent; an admin sets it with PUT /api/admin/agents/{id}/effector", ErrBaseURLMismatch)
	case normalized != ae.BaseURL:
		return nil, fmt.Errorf("%w: the instance's base URL %q differs from the agent's %q", ErrBaseURLMismatch, reg.BaseURL, ae.BaseURL)
	}
	if s.needsVerify(ae) {
		s.enqueueVerify(ctx, agentID)
	}
	return &types.EffectorRegistrationResult{Revision: revision, DeliveryKeys: s.DeliveryKeys()}, nil
}

// encodeActionParams encodes a registered action's params for its columns; each is null when
// not set.
func encodeActionParams(p *types.EffectorActionParams) (schema, defaults, locked datatypes.JSON, err error) {
	if p == nil {
		return nil, nil, nil, nil
	}
	if !params.IsEmpty(p.Schema) {
		schema = datatypes.JSON(p.Schema)
	}
	if defaults, err = effectors.EncodeParams(p.Defaults); err != nil {
		return nil, nil, nil, err
	}
	if len(p.Locked) > 0 {
		raw, err := json.Marshal(p.Locked)
		if err != nil {
			return nil, nil, nil, err
		}
		locked = datatypes.JSON(raw)
	}
	return schema, defaults, locked, nil
}

// RecheckRuleActions sets each of the agent's rule actions ok when a fresh instance registers
// its effector action and the rule action's params still match the registered schema and
// locks, degraded otherwise.
func (s *Service) RecheckRuleActions(ctx context.Context, tx *gorm.DB, agentID uuid.UUID) error {
	var actions []effectors.RuleAction
	if err := tx.WithContext(ctx).Where("agent_id = ?", agentID).Find(&actions).Error; err != nil {
		return err
	}
	lookedUp := map[string]*rules.RegisteredAction{}
	for _, a := range actions {
		registered, seen := lookedUp[a.EffectorAction]
		if !seen {
			var err error
			registered, err = rules.LookupEffectorAction(ctx, tx, agentID, a.EffectorAction, s.staleAfter, s.now())
			if err != nil {
				return err
			}
			lookedUp[a.EffectorAction] = registered
		}
		ok := registered != nil && registered.Fresh && rules.ParamsMatch(&registered.Action, a.Params)
		status := effectors.RuleActionStatusDegraded
		if ok {
			status = effectors.RuleActionStatusOK
		}
		if status != a.Status {
			if err := tx.Model(&effectors.RuleAction{}).Where("id = ?", a.ID).Update("status", status).Error; err != nil {
				return err
			}
		}
	}
	return nil
}

// HeldPair is one (effect ID, generation) of a held set.
type HeldPair struct {
	ID         string
	Generation int64
}

// HeldDigest is the heartbeat's held_digest over pairs, in the agent's format: "sha256:" and
// the hex SHA-256 over "<effect-id> <generation>\n" lines sorted by effect ID. An empty set
// hashes the empty string.
func HeldDigest(pairs []HeldPair) string {
	sorted := slices.Clone(pairs)
	slices.SortFunc(sorted, func(a, b HeldPair) int { return strings.Compare(a.ID, b.ID) })
	h := sha256.New()
	for _, p := range sorted {
		h.Write([]byte(p.ID))
		h.Write([]byte{' '})
		h.Write([]byte(strconv.FormatInt(p.Generation, 10)))
		h.Write([]byte{'\n'})
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}

// DesiredHeldDigest is the digest of the set the API wants the agent to hold.
func (s *Service) DesiredHeldDigest(ctx context.Context, agentID uuid.UUID) (string, error) {
	var rows []struct {
		ID         uuid.UUID
		Generation int64
	}
	if err := s.db.WithContext(ctx).Model(&effectors.Effect{}).Select("id", "generation").
		Where("agent_id = ? AND held", agentID).Scan(&rows).Error; err != nil {
		return "", err
	}
	pairs := make([]HeldPair, 0, len(rows))
	for _, r := range rows {
		pairs = append(pairs, HeldPair{ID: r.ID.String(), Generation: r.Generation})
	}
	return HeldDigest(pairs), nil
}

// Heartbeat handles a heartbeat's effector block: it stores the held digest, re-checks the
// agent's rule actions, compares the digest with the desired held set, consumes an admin's
// resync request, and enqueues verification while it's pending.
func (s *Service) Heartbeat(ctx context.Context, agentID, instanceID uuid.UUID, block types.EffectorHeartbeat) (*types.EffectorHeartbeatResponse, error) {
	db := s.db.WithContext(ctx)
	now := s.now().UTC()
	digest := block.HeldDigest
	if err := db.Model(&effectors.AgentEffectorInstance{}).Where("agent_id = ? AND instance_id = ?", agentID, instanceID).
		Updates(map[string]any{"held_digest": digest, "heartbeat_at": now}).Error; err != nil {
		return nil, err
	}
	// A heartbeat keeps the instance fresh: rule actions degraded while it was stale recover.
	if err := s.RecheckRuleActions(ctx, s.db, agentID); err != nil {
		s.logger.Warnw("Failed to re-check the agent's rule actions", "agent_id", agentID, "error", err)
	}
	desired, err := s.DesiredHeldDigest(ctx, agentID)
	if err != nil {
		return nil, err
	}
	resync := desired != digest
	res := db.Model(&effectors.AgentEffector{}).Where("agent_id = ? AND resync_requested", agentID).
		Updates(map[string]any{"resync_requested": false, "updated_at": now})
	if res.Error != nil {
		return nil, res.Error
	}
	if res.RowsAffected > 0 {
		resync = true
	}
	ae, err := s.agentEffector(ctx, s.db, agentID)
	if err != nil {
		return nil, err
	}
	if s.needsVerify(ae) {
		s.enqueueVerify(ctx, agentID)
	}
	return &types.EffectorHeartbeatResponse{Resync: resync, DeliveryKeys: s.DeliveryKeys()}, nil
}

// hasActions reports whether the agent has registered any effector action.
func (s *Service) hasActions(ctx context.Context, agentID uuid.UUID) (bool, error) {
	var n int64
	err := s.db.WithContext(ctx).Model(&effectors.EffectorAction{}).Where("agent_id = ?", agentID).Limit(1).Count(&n).Error
	return n > 0, err
}

// ListEffects returns one page of the effects the agent holds, ordered by ID, with their
// documents built now. cursor is the previous page's next cursor ("" for the first page);
// the returned cursor is "" on the last page.
func (s *Service) ListEffects(ctx context.Context, agentID uuid.UUID, plugin, state, cursor string, limit int) ([]types.Effect, string, error) {
	ok, err := s.hasActions(ctx, agentID)
	if err != nil {
		return nil, "", err
	}
	if !ok {
		return nil, "", ErrNoActions
	}
	if limit <= 0 {
		limit = DefaultEffectsPageSize
	}
	q := s.db.WithContext(ctx).Model(&effectors.Effect{}).Where("agent_id = ? AND held", agentID).Order("id").Limit(limit + 1)
	if cursor != "" {
		after, err := uuid.Parse(cursor)
		if err != nil {
			return nil, "", &ValidationError{Fields: map[string]any{"cursor": "invalid cursor"}}
		}
		q = q.Where("id > ?", after)
	}
	if state != "" {
		q = q.Where("state = ?", state)
	}
	if plugin != "" {
		q = q.Where("effector_action IN (?)", s.db.Model(&effectors.EffectorAction{}).Distinct("name").Where("agent_id = ? AND plugin = ?", agentID, plugin))
	}
	var ids []uuid.UUID
	if err := q.Pluck("id", &ids).Error; err != nil {
		return nil, "", err
	}
	next := ""
	if len(ids) > limit {
		ids = ids[:limit]
		next = ids[len(ids)-1].String()
	}
	out := make([]types.Effect, 0, len(ids))
	for _, id := range ids {
		hook, _, err := effects.LoadWebhook(ctx, s.db, id, s.webBaseURL)
		if errors.Is(err, effects.ErrEffectNotFound) {
			continue
		}
		if err != nil {
			return nil, "", err
		}
		out = append(out, *hook.Effect)
	}
	return out, next, nil
}

// GetEffect returns one of the agent's effects at its current generation.
func (s *Service) GetEffect(ctx context.Context, agentID, effectID uuid.UUID) (*types.Effect, error) {
	ok, err := s.hasActions(ctx, agentID)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, ErrNoActions
	}
	var n int64
	if err := s.db.WithContext(ctx).Model(&effectors.Effect{}).Where("id = ? AND agent_id = ?", effectID, agentID).Count(&n).Error; err != nil {
		return nil, err
	}
	if n == 0 {
		return nil, ErrEffectNotFound
	}
	hook, _, err := effects.LoadWebhook(ctx, s.db, effectID, s.webBaseURL)
	if errors.Is(err, effects.ErrEffectNotFound) {
		return nil, ErrEffectNotFound
	}
	if err != nil {
		return nil, err
	}
	return hook.Effect, nil
}

// MergeRefs merges reported refs into stored ones key by key: reported keys overwrite, a
// null value removes the key, unmentioned keys are kept.
func MergeRefs(stored, reported map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range stored {
		out[k] = v
	}
	for k, v := range reported {
		if v == nil {
			delete(out, k)
			continue
		}
		out[k] = v
	}
	return out
}

// isFinal reports whether a status for an effect in state ends its time in the held set
// (wire-interface.md "What the agent holds"): finished and inactive state effects once
// applied; event effects on any final status.
func isFinal(state, status string) bool {
	switch state {
	case effectors.EffectStateFinished, effectors.EffectStateInactive:
		return status == types.EffectStatusApplied
	case types.EffectStateOccurred:
		return status == types.EffectStatusApplied || status == types.EffectStatusFailed || status == types.EffectStatusDismissed
	}
	return false
}

// ReportStatus records an agent's status report for one of its effects
// (PUT /api/agent/effects/{id}/status): status and message replaced, refs merged, links
// replaced when present. A report of the current generation's final status drops the effect
// from the held set.
func (s *Service) ReportStatus(ctx context.Context, agentID, effectID uuid.UUID, r types.EffectStatusReport) error {
	if err := ValidateStatusReport(r); err != nil {
		return err
	}
	ok, err := s.hasActions(ctx, agentID)
	if err != nil {
		return err
	}
	if !ok {
		return ErrNoActions
	}
	return s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var e effectors.Effect
		err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&e, "id = ? AND agent_id = ?", effectID, agentID).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return ErrEffectNotFound
		}
		if err != nil {
			return err
		}
		if r.Generation > e.Generation {
			return &ValidationError{Fields: map[string]any{"generation": fmt.Sprintf("generation %d doesn't exist (current %d)", r.Generation, e.Generation)}}
		}
		if e.AppliedGeneration != nil && r.Generation < *e.AppliedGeneration {
			return fmt.Errorf("%w: reported %d, already %d", ErrStaleGeneration, r.Generation, *e.AppliedGeneration)
		}
		updates := map[string]any{
			"applied_generation": r.Generation,
			"applied_status":     r.Status,
			"applied_message":    nil,
			"applied_at":         s.now().UTC(),
			"updated_at":         s.now().UTC(),
		}
		if r.Message != "" {
			updates["applied_message"] = r.Message
		}
		if !r.ObservedAt.IsZero() {
			updates["applied_at"] = r.ObservedAt.UTC()
		}
		if r.Refs != nil {
			stored := map[string]any{}
			if len(e.AppliedRefs) > 0 {
				if err := json.Unmarshal(e.AppliedRefs, &stored); err != nil {
					stored = map[string]any{}
				}
			}
			raw, err := json.Marshal(MergeRefs(stored, r.Refs))
			if err != nil {
				return err
			}
			updates["applied_refs"] = datatypes.JSON(raw)
		}
		if r.Links != nil {
			raw, err := json.Marshal(r.Links)
			if err != nil {
				return err
			}
			updates["applied_links"] = datatypes.JSON(raw)
		}
		if e.Held && r.Generation == e.Generation && isFinal(e.State, r.Status) {
			updates["held"] = false
		}
		return tx.Model(&effectors.Effect{}).Where("id = ?", e.ID).Updates(updates).Error
	})
}

func nonNilSlice[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}
