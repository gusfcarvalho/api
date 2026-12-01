package handler

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"time"

	"github.com/compliance-framework/api/internal/api"
	"github.com/compliance-framework/api/internal/api/middleware"
	"github.com/compliance-framework/api/internal/authn"
	"github.com/compliance-framework/api/internal/authz"
	"github.com/compliance-framework/api/internal/config"
	"github.com/compliance-framework/api/internal/service"
	"github.com/compliance-framework/api/internal/service/relational"
	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"github.com/compliance-framework/api/internal/service/rules"
	"github.com/google/uuid"
	"github.com/labstack/echo/v5"
	"go.uber.org/zap"
	"gorm.io/gorm"
)

// RulesHandler serves effector rules and their actions (docs/effectors/user-interface.md,
// Routes).
type RulesHandler struct {
	sugar      *zap.SugaredLogger
	db         *gorm.DB
	config     *config.Config
	env        *rules.Env
	pdp        authz.PDP
	lifecycle  rules.Lifecycle
	staleAfter time.Duration
	now        func() time.Time
}

// NewRulesHandler builds the handler with the evidence source's CEL environment. pdp checks
// the source read a save needs; lifecycle (nil: none) applies rule changes to effects.
func NewRulesHandler(sugar *zap.SugaredLogger, db *gorm.DB, cfg *config.Config, pdp authz.PDP, lifecycle rules.Lifecycle) (*RulesHandler, error) {
	var effectorCfg *config.EffectorConfig
	staleAfter := config.DefaultAgentsConfig().InstanceStaleAfter
	if cfg != nil {
		effectorCfg = cfg.Effector
		if cfg.Agents != nil && cfg.Agents.InstanceStaleAfter > 0 {
			staleAfter = cfg.Agents.InstanceStaleAfter
		}
	}
	env, err := rules.NewEvidenceEnv(effectorCfg.CostLimit())
	if err != nil {
		return nil, err
	}
	return &RulesHandler{sugar: sugar, db: db, config: cfg, env: env, pdp: pdp, lifecycle: lifecycle, staleAfter: staleAfter, now: time.Now}, nil
}

// Register mounts the rule routes on /rules.
func (h *RulesHandler) Register(g *echo.Group, guard middleware.ResourceGuard) {
	g.GET("/sources", h.Sources, guard.Read())
	g.POST("/preview", h.Preview, guard.Read())
	g.GET("", h.List, guard.Read())
	g.POST("", h.Create, guard.Create())
	g.GET("/:id", h.Get, guard.Read())
	g.PUT("/:id", h.Update, guard.Update())
	g.DELETE("/:id", h.Delete, guard.Delete())
	g.PUT("/:id/enabled", h.SetEnabled, guard.Update())
	g.POST("/:id/actions", h.CreateAction, guard.Update())
	g.GET("/:id/actions/:actionId", h.GetAction, guard.Read())
	g.PUT("/:id/actions/:actionId", h.UpdateAction, guard.Update())
	g.DELETE("/:id/actions/:actionId", h.DeleteAction, guard.Update())
}

// ── Request and response shapes ─────────────────────────────────────────────────────────

// ruleRequest is a rule as written (kebab-case JSON). Actions are only read on create and
// preview; afterwards they're resources of their own.
type ruleRequest struct {
	Name        string              `json:"name"`
	Description string              `json:"description"`
	Enabled     *bool               `json:"enabled,omitempty"`
	Trigger     ruleTrigger         `json:"trigger"`
	Actions     []ruleActionRequest `json:"actions,omitempty"`
}

// ruleTrigger is a rule's trigger. Phase 1 supports state rules (`when`) only.
type ruleTrigger struct {
	Source string `json:"source"`
	// Kind is set on responses: state.
	Kind string `json:"kind,omitempty"`
	// When is CEL returning bool, over `subject` and `now`.
	When string `json:"when"`
	// On and If are event rules, not in phase 1.
	On []string `json:"on,omitempty"`
	If string   `json:"if,omitempty"`
	// For is how long when must hold for a subject before it counts (30m, 7d).
	For string `json:"for,omitempty"`
}

// ruleActionRequest is one rule action as written.
type ruleActionRequest struct {
	Effector   ruleActionEffector `json:"effector"`
	Target     ruleActionTarget   `json:"target"`
	Delay      string             `json:"delay,omitempty"`
	Repeat     string             `json:"repeat,omitempty"`
	MaxRepeats int                `json:"max-repeats,omitempty"`
	// Params are values for the effector action's parameters: only fields its plugin's schema
	// declares and its operator doesn't lock (docs/effectors/action-parameters.md).
	Params map[string]any `json:"params,omitempty"`
}

// ruleActionEffector names the agent (an ID, or a name exactly one active agent has) and the
// effector action it registered.
type ruleActionEffector struct {
	Agent string `json:"agent"`
	// AgentName is set on responses.
	AgentName string `json:"agent-name,omitempty"`
	Action    string `json:"action"`
}

// ruleActionTarget has exactly one of a fixed identity and a CEL expression.
type ruleActionTarget struct {
	Identity string `json:"identity,omitempty"`
	Expr     string `json:"expr,omitempty"`
}

type ruleActionResponse struct {
	ID         uuid.UUID          `json:"id"`
	Effector   ruleActionEffector `json:"effector"`
	Target     ruleActionTarget   `json:"target"`
	Delay      string             `json:"delay,omitempty"`
	Repeat     string             `json:"repeat,omitempty"`
	MaxRepeats int                `json:"max-repeats,omitempty"`
	// Params are the values the rule set for the action's parameters ({} when none).
	Params map[string]any `json:"params"`
	// Status is ok, or degraded when no fresh instance of the agent registers the action or
	// its params no longer match the registered parameter schema and locks.
	Status    string    `json:"status"`
	CreatedAt time.Time `json:"created-at"`
	UpdatedAt time.Time `json:"updated-at"`
	Warnings  []string  `json:"warnings,omitempty"`
}

type ruleErrorResponse struct {
	RuleActionID *uuid.UUID `json:"rule-action-id,omitempty"`
	SubjectID    uuid.UUID  `json:"subject-id"`
	Expression   string     `json:"expression"`
	Error        string     `json:"error"`
	Count        int64      `json:"count"`
	FirstSeen    time.Time  `json:"first-seen"`
	LastSeen     time.Time  `json:"last-seen"`
}

type ruleResponse struct {
	ID          uuid.UUID            `json:"id"`
	Name        string               `json:"name"`
	Description string               `json:"description"`
	Enabled     bool                 `json:"enabled"`
	Trigger     ruleTrigger          `json:"trigger"`
	Actions     []ruleActionResponse `json:"actions"`
	CreatedBy   *uuid.UUID           `json:"created-by,omitempty"`
	CreatedAt   time.Time            `json:"created-at"`
	UpdatedBy   *uuid.UUID           `json:"updated-by,omitempty"`
	UpdatedAt   time.Time            `json:"updated-at"`
	// Errors are recent evaluation failures (GET one rule only).
	Errors []ruleErrorResponse `json:"errors,omitempty"`
	// Warnings from validation (save responses only), such as unguarded map lookups.
	Warnings []string `json:"warnings,omitempty"`
}

type ruleEnabledRequest struct {
	Enabled bool `json:"enabled"`
}

// fieldErrors collects validation errors by field path; they're returned as a 422.
type fieldErrors map[string]any

func (fe fieldErrors) add(field, msg string) {
	if existing, ok := fe[field]; ok {
		fe[field] = fmt.Sprintf("%v; %s", existing, msg)
		return
	}
	fe[field] = msg
}

func unprocessable(ctx *echo.Context, fe fieldErrors) error {
	return ctx.JSON(http.StatusUnprocessableEntity, api.Error{Errors: fe})
}

// ── Validation ──────────────────────────────────────────────────────────────────────────

// validatedTrigger is a trigger that passed validation.
type validatedTrigger struct {
	source     rules.Source
	kind       string
	when       string
	forSeconds int64
	compiled   *rules.Compiled
	warnings   []string
}

func (h *RulesHandler) validateTrigger(t ruleTrigger, fe fieldErrors) (*validatedTrigger, bool) {
	out := &validatedTrigger{kind: effectors.RuleKindState}
	src, ok := rules.SourceByName(strings.TrimSpace(t.Source))
	if !ok {
		fe.add("trigger.source", fmt.Sprintf("unknown source %q; see GET /api/rules/sources", t.Source))
		return nil, false
	}
	out.source = src
	if len(t.On) > 0 || t.If != "" {
		fe.add("trigger.on", fmt.Sprintf("%s has no event rules (on, if); use when", src.Name))
	}
	out.when = t.When
	compiled, err := h.env.Compile(rules.ExprWhen, t.When)
	if err != nil {
		fe.add("trigger.when", err.Error())
	} else {
		out.compiled = compiled
		for _, w := range compiled.Warnings {
			out.warnings = append(out.warnings, "trigger.when: "+w.String())
		}
	}
	seconds, err := rules.ParseDuration(t.For)
	if err != nil {
		fe.add("trigger.for", err.Error())
	}
	out.forSeconds = seconds
	return out, true
}

// validatedAction is a rule action that passed validation, with what it resolved to.
type validatedAction struct {
	action     effectors.RuleAction
	agent      *relational.Agent
	registered *rules.RegisteredAction
	target     *rules.Compiled
	warnings   []string
}

func (h *RulesHandler) validateAction(ctx context.Context, prefix string, req ruleActionRequest, kind string, fe fieldErrors) *validatedAction {
	out := &validatedAction{}
	failed := false
	fail := func(field, msg string) {
		failed = true
		fe.add(prefix+field, msg)
	}

	agent, err := rules.ResolveAgent(ctx, h.db, req.Effector.Agent)
	switch {
	case errors.Is(err, rules.ErrAgentNotFound) || errors.Is(err, rules.ErrAgentAmbiguous):
		fail("effector.agent", err.Error())
	case err != nil:
		h.sugar.Errorw("Failed to resolve agent", "error", err)
		fail("effector.agent", "could not resolve the agent")
	default:
		out.agent = agent
		out.action.AgentID = *agent.ID
	}

	name := strings.TrimSpace(req.Effector.Action)
	out.action.EffectorAction = name
	if name == "" {
		fail("effector.action", "required")
	} else if out.agent != nil {
		registered, err := rules.LookupEffectorAction(ctx, h.db, *out.agent.ID, name, h.staleAfter, h.now())
		switch {
		case err != nil:
			h.sugar.Errorw("Failed to look up effector action", "error", err)
			fail("effector.action", "could not look up the effector action")
		case registered == nil:
			fail("effector.action", fmt.Sprintf("%s has no effector action %q", out.agent.Name, name))
		case !rules.SupportsKind(&registered.Action, kind):
			fail("effector.action", fmt.Sprintf("%s only registered %s rules", name, strings.Join(registered.Action.RuleKinds, ", ")))
		default:
			out.registered = registered
		}
	}

	identity := strings.TrimSpace(req.Target.Identity)
	expr := strings.TrimSpace(req.Target.Expr)
	switch {
	case identity == "" && expr == "":
		fail("target", "one of identity and expr is required")
	case identity != "" && expr != "":
		fail("target", "give either identity or expr, not both")
	case identity != "":
		out.action.TargetIdentity = &identity
		var check *effectors.EffectorAction
		if out.registered != nil {
			check = &out.registered.Action
		}
		if _, err := rules.CheckTarget(identity, check); err != nil {
			fail("target.identity", err.Error())
		}
	default:
		out.action.TargetExpr = &req.Target.Expr
		compiled, err := h.env.Compile(rules.ExprTarget, req.Target.Expr)
		if err != nil {
			fail("target.expr", err.Error())
		} else {
			out.target = compiled
			for _, w := range compiled.Warnings {
				out.warnings = append(out.warnings, prefix+"target.expr: "+w.String())
			}
		}
	}

	if out.action.DelaySeconds, err = rules.ParseDuration(req.Delay); err != nil {
		fail("delay", err.Error())
	}
	if out.action.RepeatSeconds, err = rules.ParseDuration(req.Repeat); err != nil {
		fail("repeat", err.Error())
	}
	switch {
	case req.MaxRepeats < 0:
		fail("max-repeats", "must not be negative")
	case req.MaxRepeats > 0 && out.action.RepeatSeconds == 0:
		fail("max-repeats", "max-repeats needs repeat")
	}
	out.action.MaxRepeats = req.MaxRepeats

	if out.registered != nil {
		reg := &out.registered.Action
		if reg.Schema() == nil && len(req.Params) > 0 {
			fail("params", fmt.Sprintf("%s declares no parameters", name))
		} else {
			for _, e := range rules.CheckParams(reg, req.Params) {
				field := "params"
				if e.Path != "" {
					field += "." + e.Path
				}
				fail(field, e.Message)
			}
		}
	}
	if out.action.Params, err = effectors.EncodeParams(req.Params); err != nil {
		fail("params", "must be a JSON object")
	}

	out.action.Status = effectors.RuleActionStatusOK
	if out.registered != nil && !out.registered.Fresh {
		out.action.Status = effectors.RuleActionStatusDegraded
		out.warnings = append(out.warnings, fmt.Sprintf("%seffector: no fresh instance of %s registers %s; the action is degraded until one does", prefix, out.agent.Name, name))
	}
	if failed {
		return nil
	}
	return out
}

// canReadSource checks the caller's type-level read on the source's authz resource, which
// every create and update needs. It fails closed.
func (h *RulesHandler) canReadSource(ctx *echo.Context, src rules.Source) bool {
	if h.pdp == nil {
		return false
	}
	subject := middleware.SubjectFromContext(ctx)
	reqCtx := map[string]any{"method": ctx.Request().Method, "path": ctx.Path()}
	decision, err := h.pdp.Evaluate(ctx.Request().Context(), subject, authz.ActionRead, authz.Resource{Type: src.AuthzResource}, reqCtx)
	if err != nil {
		h.sugar.Warnw("Source read check failed", "source", src.Name, "error", err)
		return false
	}
	return decision.Allow
}

func forbiddenSource(ctx *echo.Context, src rules.Source) error {
	return ctx.JSON(http.StatusForbidden, api.Error{Errors: map[string]any{
		"body": fmt.Sprintf("saving a rule over %s needs read on every %s (type-level %s:read)", src.Name, src.AuthzResource, src.AuthzResource),
	}})
}

func currentUserUUID(ctx *echo.Context) *uuid.UUID {
	claims, ok := ctx.Get("user").(*authn.UserClaims)
	if !ok || claims == nil || claims.UserUUID == "" {
		return nil
	}
	id, err := uuid.Parse(claims.UserUUID)
	if err != nil {
		return nil
	}
	return &id
}

// ── Loading and rendering ───────────────────────────────────────────────────────────────

func (h *RulesHandler) loadRule(ctx *echo.Context) (*effectors.Rule, error) {
	id, err := uuid.Parse(ctx.Param("id"))
	if err != nil {
		return nil, ctx.JSON(http.StatusBadRequest, api.InvalidUUID())
	}
	var rule effectors.Rule
	err = h.db.WithContext(ctx.Request().Context()).
		Preload("Actions", func(db *gorm.DB) *gorm.DB { return db.Order("created_at, id") }).
		First(&rule, "id = ?", id).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, ctx.JSON(http.StatusNotFound, api.NotFoundCustomMsg("rule not found"))
	}
	if err != nil {
		return nil, h.internalError(ctx, "load rule", err)
	}
	return &rule, nil
}

func (h *RulesHandler) loadAction(ctx *echo.Context, rule *effectors.Rule) (*effectors.RuleAction, error) {
	id, err := uuid.Parse(ctx.Param("actionId"))
	if err != nil {
		return nil, ctx.JSON(http.StatusBadRequest, api.InvalidUUID())
	}
	for i := range rule.Actions {
		if rule.Actions[i].ID == id {
			return &rule.Actions[i], nil
		}
	}
	return nil, ctx.JSON(http.StatusNotFound, api.NotFoundCustomMsg("rule action not found"))
}

func (h *RulesHandler) internalError(ctx *echo.Context, what string, err error) error {
	h.sugar.Errorw("Rules: "+what, "error", err)
	return ctx.JSON(http.StatusInternalServerError, api.InternalServerError())
}

// agentNames maps agent IDs to names, deleted agents included.
func (h *RulesHandler) agentNames(ctx context.Context, list []effectors.Rule) map[uuid.UUID]string {
	var ids []uuid.UUID
	for _, r := range list {
		for _, a := range r.Actions {
			ids = append(ids, a.AgentID)
		}
	}
	out := map[uuid.UUID]string{}
	if len(ids) == 0 {
		return out
	}
	var agents []relational.Agent
	if err := h.db.WithContext(ctx).Unscoped().Select("id", "name").Where("id IN ?", ids).Find(&agents).Error; err != nil {
		h.sugar.Warnw("Failed to load agent names", "error", err)
		return out
	}
	for _, a := range agents {
		out[*a.ID] = a.Name
	}
	return out
}

func renderAction(a effectors.RuleAction, names map[uuid.UUID]string) ruleActionResponse {
	out := ruleActionResponse{
		ID:         a.ID,
		Effector:   ruleActionEffector{Agent: a.AgentID.String(), AgentName: names[a.AgentID], Action: a.EffectorAction},
		Delay:      rules.FormatDuration(a.DelaySeconds),
		Repeat:     rules.FormatDuration(a.RepeatSeconds),
		MaxRepeats: a.MaxRepeats,
		Status:     a.Status,
		CreatedAt:  a.CreatedAt,
		UpdatedAt:  a.UpdatedAt,
	}
	out.Params, _ = effectors.DecodeParams(a.Params)
	if out.Params == nil {
		out.Params = map[string]any{}
	}
	if a.TargetIdentity != nil {
		out.Target.Identity = *a.TargetIdentity
	}
	if a.TargetExpr != nil {
		out.Target.Expr = *a.TargetExpr
	}
	return out
}

func renderRule(r effectors.Rule, names map[uuid.UUID]string) ruleResponse {
	out := ruleResponse{
		ID:          r.ID,
		Name:        r.Name,
		Description: r.Description,
		Enabled:     r.Enabled,
		Trigger:     ruleTrigger{Source: r.Source, Kind: r.Kind, When: r.WhenExpr, For: rules.FormatDuration(r.ForSeconds)},
		Actions:     []ruleActionResponse{},
		CreatedBy:   r.CreatedBy,
		CreatedAt:   r.CreatedAt,
		UpdatedBy:   r.UpdatedBy,
		UpdatedAt:   r.UpdatedAt,
	}
	for _, a := range r.Actions {
		out.Actions = append(out.Actions, renderAction(a, names))
	}
	return out
}

// applyChange runs the lifecycle for a change inside tx, returning the after-commit work.
func (h *RulesHandler) applyChange(ctx context.Context, tx *gorm.DB, change rules.Change) (rules.AfterCommit, error) {
	if h.lifecycle == nil {
		return nil, nil
	}
	return h.lifecycle.Apply(ctx, tx, change)
}

func (h *RulesHandler) runAfter(ctx context.Context, after rules.AfterCommit) {
	if after == nil {
		return
	}
	// The jobs were written to the outbox with the change; if enqueuing them now fails, the
	// dispatcher enqueues them.
	if err := after(ctx); err != nil {
		h.sugar.Warnw("Rules: enqueuing after commit failed; the outbox dispatcher will", "error", err)
	}
}

// touchRule records who changed a rule through one of its actions.
func (h *RulesHandler) touchRule(ctx *echo.Context, tx *gorm.DB, ruleID uuid.UUID) error {
	return tx.Model(&effectors.Rule{}).Where("id = ?", ruleID).Updates(map[string]any{
		"updated_by": currentUserUUID(ctx), "updated_at": h.now(),
	}).Error
}

// paramsDiffer compares two stored params objects by value (jsonb doesn't keep key order).
func paramsDiffer(a, b []byte) bool {
	am, errA := effectors.DecodeParams(a)
	bm, errB := effectors.DecodeParams(b)
	if errA != nil || errB != nil {
		return !bytes.Equal(a, b)
	}
	return !reflect.DeepEqual(am, bm)
}

func strPtrValue(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// ── Rules ───────────────────────────────────────────────────────────────────────────────

// Sources godoc
//
//	@Summary		List rule sources
//	@Description	The trigger catalogue: per source, the CEL declarations of its subject (types and fields with descriptions), the variables and functions expressions can use, and the rule kinds it supports.
//	@Tags			Rules
//	@Produce		json
//	@Success		200	{object}	handler.GenericDataListResponse[rules.Source]
//	@Failure		401	{object}	api.Error
//	@Failure		403	{object}	api.Error
//	@Security		OAuth2Password
//	@Router			/rules/sources [get]
func (h *RulesHandler) Sources(ctx *echo.Context) error {
	return ctx.JSON(http.StatusOK, GenericDataListResponse[rules.Source]{Data: rules.Sources()})
}

// List godoc
//
//	@Summary		List rules
//	@Description	Lists rules with their actions, newest first, paginated.
//	@Tags			Rules
//	@Produce		json
//	@Param			source	query		string	false	"Only rules over this source"
//	@Param			enabled	query		bool	false	"Only enabled (true) or disabled (false) rules"
//	@Param			page	query		int		false	"Page number (from 1)"
//	@Param			limit	query		int		false	"Page size (default 50, max 100)"
//	@Success		200		{object}	service.ListResponse[handler.ruleResponse]
//	@Failure		400		{object}	api.Error
//	@Failure		401		{object}	api.Error
//	@Failure		403		{object}	api.Error
//	@Failure		500		{object}	api.Error
//	@Security		OAuth2Password
//	@Router			/rules [get]
func (h *RulesHandler) List(ctx *echo.Context) error {
	page, err := service.NewPaginationConfig().ParseParams(ctx)
	if err != nil {
		return ctx.JSON(http.StatusBadRequest, api.NewError(err))
	}
	q := h.db.WithContext(ctx.Request().Context()).Model(&effectors.Rule{})
	if source := ctx.QueryParam("source"); source != "" {
		q = q.Where("source = ?", source)
	}
	switch ctx.QueryParam("enabled") {
	case "true":
		q = q.Where("enabled")
	case "false":
		q = q.Where("NOT enabled")
	}
	var total int64
	if err := q.Count(&total).Error; err != nil {
		return h.internalError(ctx, "count rules", err)
	}
	var list []effectors.Rule
	if err := q.Preload("Actions", func(db *gorm.DB) *gorm.DB { return db.Order("created_at, id") }).
		Order("created_at DESC, id").Limit(page.Limit).Offset(page.Offset).Find(&list).Error; err != nil {
		return h.internalError(ctx, "list rules", err)
	}
	names := h.agentNames(ctx.Request().Context(), list)
	out := make([]ruleResponse, 0, len(list))
	for _, r := range list {
		out = append(out, renderRule(r, names))
	}
	return ctx.JSON(http.StatusOK, service.NewListResponse(out, total, page.Page, page.Limit))
}

// Get godoc
//
//	@Summary		Get a rule
//	@Description	A rule with its actions and its recent evaluation errors.
//	@Tags			Rules
//	@Produce		json
//	@Param			id	path		string	true	"Rule ID"
//	@Success		200	{object}	handler.GenericDataResponse[handler.ruleResponse]
//	@Failure		400	{object}	api.Error
//	@Failure		401	{object}	api.Error
//	@Failure		403	{object}	api.Error
//	@Failure		404	{object}	api.Error
//	@Failure		500	{object}	api.Error
//	@Security		OAuth2Password
//	@Router			/rules/{id} [get]
func (h *RulesHandler) Get(ctx *echo.Context) error {
	rule, err := h.loadRule(ctx)
	if rule == nil {
		return err
	}
	out := renderRule(*rule, h.agentNames(ctx.Request().Context(), []effectors.Rule{*rule}))
	var errs []effectors.RuleError
	if err := h.db.WithContext(ctx.Request().Context()).
		Where("rule_id = ?", rule.ID).Order("last_seen DESC").Limit(100).Find(&errs).Error; err != nil {
		return h.internalError(ctx, "load rule errors", err)
	}
	for _, e := range errs {
		out.Errors = append(out.Errors, ruleErrorResponse{
			RuleActionID: e.RuleActionID, SubjectID: e.SubjectID, Expression: e.Expression,
			Error: e.Error, Count: e.Count, FirstSeen: e.FirstSeen, LastSeen: e.LastSeen,
		})
	}
	return ctx.JSON(http.StatusOK, GenericDataResponse[ruleResponse]{Data: out})
}

// Create godoc
//
//	@Summary		Create a rule
//	@Description	Creates a rule and its actions. Expressions are compiled and type-checked against the source and costed, and every action's agent, effector action, fixed target and params (against the registered parameter schema and the operator's locks) are checked; failures are a 422 with field errors. Saving needs type-level read on the source's resource (403 otherwise). An enabled rule (the default) is evaluated against every current subject in the background.
//	@Tags			Rules
//	@Accept			json
//	@Produce		json
//	@Param			rule	body		handler.ruleRequest	true	"Rule"
//	@Success		201		{object}	handler.GenericDataResponse[handler.ruleResponse]
//	@Failure		400		{object}	api.Error
//	@Failure		401		{object}	api.Error
//	@Failure		403		{object}	api.Error
//	@Failure		422		{object}	api.Error
//	@Failure		500		{object}	api.Error
//	@Security		OAuth2Password
//	@Router			/rules [post]
func (h *RulesHandler) Create(ctx *echo.Context) error {
	var req ruleRequest
	if err := ctx.Bind(&req); err != nil {
		return ctx.JSON(http.StatusBadRequest, api.NewError(err))
	}
	fe := fieldErrors{}
	if strings.TrimSpace(req.Name) == "" {
		fe.add("name", "required")
	}
	trigger, ok := h.validateTrigger(req.Trigger, fe)
	if ok && !h.canReadSource(ctx, trigger.source) {
		return forbiddenSource(ctx, trigger.source)
	}
	kind := effectors.RuleKindState
	var actions []*validatedAction
	for i, a := range req.Actions {
		if v := h.validateAction(ctx.Request().Context(), fmt.Sprintf("actions[%d].", i), a, kind, fe); v != nil {
			actions = append(actions, v)
		}
	}
	if len(fe) > 0 {
		return unprocessable(ctx, fe)
	}

	user := currentUserUUID(ctx)
	rule := effectors.Rule{
		Name:        strings.TrimSpace(req.Name),
		Description: req.Description,
		Source:      trigger.source.Name,
		Kind:        kind,
		WhenExpr:    trigger.when,
		ForSeconds:  trigger.forSeconds,
		Enabled:     req.Enabled == nil || *req.Enabled,
		CreatedBy:   user,
		UpdatedBy:   user,
	}
	warnings := append([]string{}, trigger.warnings...)
	for _, a := range actions {
		rule.Actions = append(rule.Actions, a.action)
		warnings = append(warnings, a.warnings...)
	}

	var after rules.AfterCommit
	err := h.db.WithContext(ctx.Request().Context()).Transaction(func(tx *gorm.DB) error {
		if err := tx.Create(&rule).Error; err != nil {
			return err
		}
		if !rule.Enabled {
			return nil
		}
		var err error
		after, err = h.applyChange(ctx.Request().Context(), tx, rules.Change{Kind: rules.RuleCreated, Rule: rule})
		return err
	})
	if err != nil {
		return h.internalError(ctx, "create rule", err)
	}
	h.runAfter(ctx.Request().Context(), after)

	out := renderRule(rule, h.agentNames(ctx.Request().Context(), []effectors.Rule{rule}))
	out.Warnings = warnings
	return ctx.JSON(http.StatusCreated, GenericDataResponse[ruleResponse]{Data: out})
}

// Update godoc
//
//	@Summary		Update a rule
//	@Description	Changes the rule's own fields: name, description and trigger (its source can't change). Actions change through their own routes. A trigger change re-evaluates the rule; effects are diffed by (action, target), so unchanged effects keep their state and generation. Needs type-level read on the source's resource.
//	@Tags			Rules
//	@Accept			json
//	@Produce		json
//	@Param			id		path		string				true	"Rule ID"
//	@Param			rule	body		handler.ruleRequest	true	"Rule (actions are ignored)"
//	@Success		200		{object}	handler.GenericDataResponse[handler.ruleResponse]
//	@Failure		400		{object}	api.Error
//	@Failure		401		{object}	api.Error
//	@Failure		403		{object}	api.Error
//	@Failure		404		{object}	api.Error
//	@Failure		422		{object}	api.Error
//	@Failure		500		{object}	api.Error
//	@Security		OAuth2Password
//	@Router			/rules/{id} [put]
func (h *RulesHandler) Update(ctx *echo.Context) error {
	rule, err := h.loadRule(ctx)
	if rule == nil {
		return err
	}
	var req ruleRequest
	if err := ctx.Bind(&req); err != nil {
		return ctx.JSON(http.StatusBadRequest, api.NewError(err))
	}
	fe := fieldErrors{}
	if strings.TrimSpace(req.Name) == "" {
		fe.add("name", "required")
	}
	if req.Trigger.Source == "" {
		req.Trigger.Source = rule.Source
	}
	trigger, ok := h.validateTrigger(req.Trigger, fe)
	if ok && trigger.source.Name != rule.Source {
		fe.add("trigger.source", "a rule's source can't change; create a new rule")
	}
	if ok && !h.canReadSource(ctx, trigger.source) {
		return forbiddenSource(ctx, trigger.source)
	}
	if len(fe) > 0 {
		return unprocessable(ctx, fe)
	}

	whenChanged := trigger.when != rule.WhenExpr
	triggerChanged := whenChanged || trigger.forSeconds != rule.ForSeconds
	rule.Name = strings.TrimSpace(req.Name)
	rule.Description = req.Description
	rule.WhenExpr = trigger.when
	rule.ForSeconds = trigger.forSeconds
	rule.UpdatedBy = currentUserUUID(ctx)

	var after rules.AfterCommit
	err = h.db.WithContext(ctx.Request().Context()).Transaction(func(tx *gorm.DB) error {
		if err := tx.Model(&effectors.Rule{}).Where("id = ?", rule.ID).Updates(map[string]any{
			"name": rule.Name, "description": rule.Description, "when_expr": rule.WhenExpr,
			"for_seconds": rule.ForSeconds, "updated_by": rule.UpdatedBy, "updated_at": h.now(),
		}).Error; err != nil {
			return err
		}
		if whenChanged {
			if err := rules.ClearErrors(tx, rule.ID, nil); err != nil {
				return err
			}
		}
		if !triggerChanged || !rule.Enabled {
			return nil
		}
		var err error
		after, err = h.applyChange(ctx.Request().Context(), tx, rules.Change{Kind: rules.RuleTriggerChanged, Rule: *rule})
		return err
	})
	if err != nil {
		return h.internalError(ctx, "update rule", err)
	}
	h.runAfter(ctx.Request().Context(), after)

	updated, err := h.loadRule(ctx)
	if updated == nil {
		return err
	}
	out := renderRule(*updated, h.agentNames(ctx.Request().Context(), []effectors.Rule{*updated}))
	out.Warnings = trigger.warnings
	return ctx.JSON(http.StatusOK, GenericDataResponse[ruleResponse]{Data: out})
}

// Delete godoc
//
//	@Summary		Delete a rule
//	@Description	Deletes a rule and its actions. Its effects are cleared on their agents (transition removed).
//	@Tags			Rules
//	@Param			id	path	string	true	"Rule ID"
//	@Success		204
//	@Failure		400	{object}	api.Error
//	@Failure		401	{object}	api.Error
//	@Failure		403	{object}	api.Error
//	@Failure		404	{object}	api.Error
//	@Failure		500	{object}	api.Error
//	@Security		OAuth2Password
//	@Router			/rules/{id} [delete]
func (h *RulesHandler) Delete(ctx *echo.Context) error {
	rule, err := h.loadRule(ctx)
	if rule == nil {
		return err
	}
	var after rules.AfterCommit
	err = h.db.WithContext(ctx.Request().Context()).Transaction(func(tx *gorm.DB) error {
		if err := tx.Where("rule_id = ?", rule.ID).Delete(&effectors.RuleAction{}).Error; err != nil {
			return err
		}
		if err := tx.Model(&effectors.Rule{}).Where("id = ?", rule.ID).Update("enabled", false).Error; err != nil {
			return err
		}
		if err := tx.Delete(&effectors.Rule{}, "id = ?", rule.ID).Error; err != nil {
			return err
		}
		var err error
		after, err = h.applyChange(ctx.Request().Context(), tx, rules.Change{Kind: rules.RuleDeleted, Rule: *rule})
		return err
	})
	if err != nil {
		return h.internalError(ctx, "delete rule", err)
	}
	h.runAfter(ctx.Request().Context(), after)
	return ctx.NoContent(http.StatusNoContent)
}

// SetEnabled godoc
//
//	@Summary		Enable or disable a rule
//	@Description	Disabling clears every effect of the rule (transition disabled) and stops evaluating it. Enabling evaluates it again from scratch. Needs type-level read on the source's resource.
//	@Tags			Rules
//	@Accept			json
//	@Produce		json
//	@Param			id		path		string						true	"Rule ID"
//	@Param			body	body		handler.ruleEnabledRequest	true	"Enabled"
//	@Success		200		{object}	handler.GenericDataResponse[handler.ruleResponse]
//	@Failure		400		{object}	api.Error
//	@Failure		401		{object}	api.Error
//	@Failure		403		{object}	api.Error
//	@Failure		404		{object}	api.Error
//	@Failure		500		{object}	api.Error
//	@Security		OAuth2Password
//	@Router			/rules/{id}/enabled [put]
func (h *RulesHandler) SetEnabled(ctx *echo.Context) error {
	rule, err := h.loadRule(ctx)
	if rule == nil {
		return err
	}
	var req ruleEnabledRequest
	if err := ctx.Bind(&req); err != nil {
		return ctx.JSON(http.StatusBadRequest, api.NewError(err))
	}
	if src, ok := rules.SourceByName(rule.Source); ok && !h.canReadSource(ctx, src) {
		return forbiddenSource(ctx, src)
	}
	if req.Enabled != rule.Enabled {
		rule.Enabled = req.Enabled
		rule.UpdatedBy = currentUserUUID(ctx)
		kind := rules.RuleDisabled
		if req.Enabled {
			kind = rules.RuleEnabled
		}
		var after rules.AfterCommit
		err := h.db.WithContext(ctx.Request().Context()).Transaction(func(tx *gorm.DB) error {
			if err := tx.Model(&effectors.Rule{}).Where("id = ?", rule.ID).Updates(map[string]any{
				"enabled": rule.Enabled, "updated_by": rule.UpdatedBy, "updated_at": h.now(),
			}).Error; err != nil {
				return err
			}
			var err error
			after, err = h.applyChange(ctx.Request().Context(), tx, rules.Change{Kind: kind, Rule: *rule})
			return err
		})
		if err != nil {
			return h.internalError(ctx, "enable rule", err)
		}
		h.runAfter(ctx.Request().Context(), after)
	}
	updated, err := h.loadRule(ctx)
	if updated == nil {
		return err
	}
	return ctx.JSON(http.StatusOK, GenericDataResponse[ruleResponse]{Data: renderRule(*updated, h.agentNames(ctx.Request().Context(), []effectors.Rule{*updated}))})
}

// ── Rule actions ────────────────────────────────────────────────────────────────────────

// CreateAction godoc
//
//	@Summary		Add a rule action
//	@Description	Adds an action to a rule; the API assigns its ID, which never changes. Validated like the actions of a new rule, params included (checked against the registered parameter schema and the operator's locks: 422 with params.<path> fields). Needs type-level read on the source's resource.
//	@Tags			Rules
//	@Accept			json
//	@Produce		json
//	@Param			id		path		string						true	"Rule ID"
//	@Param			action	body		handler.ruleActionRequest	true	"Rule action"
//	@Success		201		{object}	handler.GenericDataResponse[handler.ruleActionResponse]
//	@Failure		400		{object}	api.Error
//	@Failure		401		{object}	api.Error
//	@Failure		403		{object}	api.Error
//	@Failure		404		{object}	api.Error
//	@Failure		422		{object}	api.Error
//	@Failure		500		{object}	api.Error
//	@Security		OAuth2Password
//	@Router			/rules/{id}/actions [post]
func (h *RulesHandler) CreateAction(ctx *echo.Context) error {
	rule, err := h.loadRule(ctx)
	if rule == nil {
		return err
	}
	var req ruleActionRequest
	if err := ctx.Bind(&req); err != nil {
		return ctx.JSON(http.StatusBadRequest, api.NewError(err))
	}
	if src, ok := rules.SourceByName(rule.Source); ok && !h.canReadSource(ctx, src) {
		return forbiddenSource(ctx, src)
	}
	fe := fieldErrors{}
	v := h.validateAction(ctx.Request().Context(), "", req, rule.Kind, fe)
	if v == nil {
		return unprocessable(ctx, fe)
	}
	action := v.action
	action.RuleID = rule.ID
	var after rules.AfterCommit
	err = h.db.WithContext(ctx.Request().Context()).Transaction(func(tx *gorm.DB) error {
		if err := tx.Create(&action).Error; err != nil {
			return err
		}
		if err := h.touchRule(ctx, tx, rule.ID); err != nil {
			return err
		}
		if !rule.Enabled {
			return nil
		}
		var err error
		after, err = h.applyChange(ctx.Request().Context(), tx, rules.Change{Kind: rules.ActionCreated, Rule: *rule, Action: &action})
		return err
	})
	if err != nil {
		return h.internalError(ctx, "create rule action", err)
	}
	h.runAfter(ctx.Request().Context(), after)
	out := renderAction(action, map[uuid.UUID]string{action.AgentID: v.agent.Name})
	out.Warnings = v.warnings
	return ctx.JSON(http.StatusCreated, GenericDataResponse[ruleActionResponse]{Data: out})
}

// GetAction godoc
//
//	@Summary	Get a rule action
//	@Tags		Rules
//	@Produce	json
//	@Param		id			path		string	true	"Rule ID"
//	@Param		actionId	path		string	true	"Rule action ID"
//	@Success	200			{object}	handler.GenericDataResponse[handler.ruleActionResponse]
//	@Failure	400			{object}	api.Error
//	@Failure	401			{object}	api.Error
//	@Failure	403			{object}	api.Error
//	@Failure	404			{object}	api.Error
//	@Failure	500			{object}	api.Error
//	@Security	OAuth2Password
//	@Router		/rules/{id}/actions/{actionId} [get]
func (h *RulesHandler) GetAction(ctx *echo.Context) error {
	rule, err := h.loadRule(ctx)
	if rule == nil {
		return err
	}
	action, err := h.loadAction(ctx, rule)
	if action == nil {
		return err
	}
	names := h.agentNames(ctx.Request().Context(), []effectors.Rule{*rule})
	return ctx.JSON(http.StatusOK, GenericDataResponse[ruleActionResponse]{Data: renderAction(*action, names)})
}

// UpdateAction godoc
//
//	@Summary		Change a rule action
//	@Description	Replaces an action's effector, target, delay, repeat, max repeats and params. A changed agent or effector action clears the action's effects on the old agent (transition removed) and evaluates it from scratch; other changes re-evaluate it, diffing effects by target. Changed params are checked against the registered parameter schema and the operator's locks (422 with params.<path> fields) and redeliver every active or finished effect of the action (transition redelivered). Needs type-level read on the source's resource.
//	@Tags			Rules
//	@Accept			json
//	@Produce		json
//	@Param			id			path		string						true	"Rule ID"
//	@Param			actionId	path		string						true	"Rule action ID"
//	@Param			action		body		handler.ruleActionRequest	true	"Rule action"
//	@Success		200			{object}	handler.GenericDataResponse[handler.ruleActionResponse]
//	@Failure		400			{object}	api.Error
//	@Failure		401			{object}	api.Error
//	@Failure		403			{object}	api.Error
//	@Failure		404			{object}	api.Error
//	@Failure		422			{object}	api.Error
//	@Failure		500			{object}	api.Error
//	@Security		OAuth2Password
//	@Router			/rules/{id}/actions/{actionId} [put]
func (h *RulesHandler) UpdateAction(ctx *echo.Context) error {
	rule, err := h.loadRule(ctx)
	if rule == nil {
		return err
	}
	current, err := h.loadAction(ctx, rule)
	if current == nil {
		return err
	}
	var req ruleActionRequest
	if err := ctx.Bind(&req); err != nil {
		return ctx.JSON(http.StatusBadRequest, api.NewError(err))
	}
	if src, ok := rules.SourceByName(rule.Source); ok && !h.canReadSource(ctx, src) {
		return forbiddenSource(ctx, src)
	}
	fe := fieldErrors{}
	v := h.validateAction(ctx.Request().Context(), "", req, rule.Kind, fe)
	if v == nil {
		return unprocessable(ctx, fe)
	}
	next := v.action
	next.ID, next.RuleID, next.CreatedAt = current.ID, current.RuleID, current.CreatedAt

	repointed := next.AgentID != current.AgentID || next.EffectorAction != current.EffectorAction
	targetChanged := strPtrValue(next.TargetIdentity) != strPtrValue(current.TargetIdentity) || strPtrValue(next.TargetExpr) != strPtrValue(current.TargetExpr)
	timingChanged := next.DelaySeconds != current.DelaySeconds || next.RepeatSeconds != current.RepeatSeconds || next.MaxRepeats != current.MaxRepeats
	paramsChanged := paramsDiffer(current.Params, next.Params)

	var after rules.AfterCommit
	err = h.db.WithContext(ctx.Request().Context()).Transaction(func(tx *gorm.DB) error {
		if err := tx.Model(&effectors.RuleAction{}).Where("id = ?", current.ID).Updates(map[string]any{
			"agent_id": next.AgentID, "effector_action": next.EffectorAction,
			"target_identity": next.TargetIdentity, "target_expr": next.TargetExpr,
			"delay_seconds": next.DelaySeconds, "repeat_seconds": next.RepeatSeconds,
			"max_repeats": next.MaxRepeats, "params": next.Params, "status": next.Status, "updated_at": h.now(),
		}).Error; err != nil {
			return err
		}
		if targetChanged || repointed {
			if err := rules.ClearErrors(tx, rule.ID, &current.ID); err != nil {
				return err
			}
		}
		if err := h.touchRule(ctx, tx, rule.ID); err != nil {
			return err
		}
		var kind rules.ChangeKind
		switch {
		case repointed:
			kind = rules.ActionRepointed
		case (targetChanged || timingChanged) && rule.Enabled:
			kind = rules.ActionChanged
		case paramsChanged && rule.Enabled:
			kind = rules.ActionParamsChanged
		default:
			return nil
		}
		var err error
		after, err = h.applyChange(ctx.Request().Context(), tx, rules.Change{Kind: kind, Rule: *rule, Action: &next, ParamsChanged: paramsChanged})
		return err
	})
	if err != nil {
		return h.internalError(ctx, "update rule action", err)
	}
	h.runAfter(ctx.Request().Context(), after)

	var saved effectors.RuleAction
	if err := h.db.WithContext(ctx.Request().Context()).First(&saved, "id = ?", current.ID).Error; err != nil {
		return h.internalError(ctx, "reload rule action", err)
	}
	out := renderAction(saved, map[uuid.UUID]string{saved.AgentID: v.agent.Name})
	out.Warnings = v.warnings
	return ctx.JSON(http.StatusOK, GenericDataResponse[ruleActionResponse]{Data: out})
}

// DeleteAction godoc
//
//	@Summary		Remove a rule action
//	@Description	Removes an action; its effects are cleared (transition removed).
//	@Tags			Rules
//	@Param			id			path	string	true	"Rule ID"
//	@Param			actionId	path	string	true	"Rule action ID"
//	@Success		204
//	@Failure		400	{object}	api.Error
//	@Failure		401	{object}	api.Error
//	@Failure		403	{object}	api.Error
//	@Failure		404	{object}	api.Error
//	@Failure		500	{object}	api.Error
//	@Security		OAuth2Password
//	@Router			/rules/{id}/actions/{actionId} [delete]
func (h *RulesHandler) DeleteAction(ctx *echo.Context) error {
	rule, err := h.loadRule(ctx)
	if rule == nil {
		return err
	}
	action, err := h.loadAction(ctx, rule)
	if action == nil {
		return err
	}
	var after rules.AfterCommit
	err = h.db.WithContext(ctx.Request().Context()).Transaction(func(tx *gorm.DB) error {
		if err := tx.Delete(&effectors.RuleAction{}, "id = ?", action.ID).Error; err != nil {
			return err
		}
		if err := h.touchRule(ctx, tx, rule.ID); err != nil {
			return err
		}
		var err error
		after, err = h.applyChange(ctx.Request().Context(), tx, rules.Change{Kind: rules.ActionDeleted, Rule: *rule, Action: action})
		return err
	})
	if err != nil {
		return h.internalError(ctx, "delete rule action", err)
	}
	h.runAfter(ctx.Request().Context(), after)
	return ctx.NoContent(http.StatusNoContent)
}
