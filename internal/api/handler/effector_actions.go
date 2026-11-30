package handler

import (
	"net/http"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/compliance-framework/api/internal/api"
	"github.com/compliance-framework/api/internal/api/middleware"
	"github.com/compliance-framework/api/internal/config"
	"github.com/compliance-framework/api/internal/service/relational"
	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"github.com/compliance-framework/api/sdk/types"
	"github.com/google/uuid"
	"github.com/labstack/echo/v5"
	"go.uber.org/zap"
	"gorm.io/gorm"
)

// EffectorActionsHandler lists the effector actions agents registered, for the rule builder.
type EffectorActionsHandler struct {
	sugar      *zap.SugaredLogger
	db         *gorm.DB
	staleAfter time.Duration
	now        func() time.Time
}

// NewEffectorActionsHandler builds the handler.
func NewEffectorActionsHandler(sugar *zap.SugaredLogger, db *gorm.DB, cfg *config.Config) *EffectorActionsHandler {
	staleAfter := config.DefaultAgentsConfig().InstanceStaleAfter
	if cfg != nil && cfg.Agents != nil && cfg.Agents.InstanceStaleAfter > 0 {
		staleAfter = cfg.Agents.InstanceStaleAfter
	}
	return &EffectorActionsHandler{sugar: sugar, db: db, staleAfter: staleAfter, now: time.Now}
}

// Register mounts the routes on /effector-actions, guarded by rule:read.
func (h *EffectorActionsHandler) Register(g *echo.Group, ruleGuard middleware.ResourceGuard) {
	g.GET("", h.List, ruleGuard.Read())
}

type effectorActionResponse struct {
	Agent              string                          `json:"agent"`
	AgentName          string                          `json:"agent-name"`
	Name               string                          `json:"name"`
	Description        string                          `json:"description,omitempty"`
	Plugin             string                          `json:"plugin"`
	Effect             string                          `json:"effect"`
	RuleKinds          []string                        `json:"rule-kinds"`
	Targets            types.EffectorActionTargets     `json:"targets"`
	TargetSchemes      []types.EffectorTargetScheme    `json:"target-schemes"`
	OnClear            string                          `json:"on-clear,omitempty"`
	PublishTargets     bool                            `json:"publish-targets"`
	SupportsExceptions bool                            `json:"supports-exceptions"`
	Observations       []types.EffectorObservationType `json:"observations"`
	// Fresh: an instance seen within the stale-after window registers it.
	Fresh bool `json:"fresh"`
	// Instances is how many registered instances carry it.
	Instances int `json:"instances"`
}

// List godoc
//
//	@Summary		List effector actions
//	@Description	The effector actions agents registered, one per (agent, action), as the most recently seen instance registered it. Filter by agent (ID), rule kind, effect type and target scheme.
//	@Tags			Rules
//	@Produce		json
//	@Param			agent			query		string	false	"Agent ID"
//	@Param			kind			query		string	false	"Rule kind the action supports (state, event)"
//	@Param			effect			query		string	false	"Effect type"
//	@Param			target-scheme	query		string	false	"A target scheme the action accepts"
//	@Success		200				{object}	handler.GenericDataListResponse[handler.effectorActionResponse]
//	@Failure		400				{object}	api.Error
//	@Failure		401				{object}	api.Error
//	@Failure		403				{object}	api.Error
//	@Failure		500				{object}	api.Error
//	@Security		OAuth2Password
//	@Router			/effector-actions [get]
func (h *EffectorActionsHandler) List(ctx *echo.Context) error {
	q := h.db.WithContext(ctx.Request().Context()).Table("ccf_effector_actions AS ea").
		Select("ea.*, COALESCE(i.heartbeat_at, i.registered_at) AS seen_at").
		Joins("LEFT JOIN ccf_agent_effector_instances i ON i.agent_id = ea.agent_id AND i.instance_id = ea.instance_id").
		Order("ea.agent_id, ea.name, seen_at DESC NULLS LAST")
	if agent := ctx.QueryParam("agent"); agent != "" {
		id, err := uuid.Parse(agent)
		if err != nil {
			return ctx.JSON(http.StatusBadRequest, api.InvalidUUID())
		}
		q = q.Where("ea.agent_id = ?", id)
	}
	if effect := ctx.QueryParam("effect"); effect != "" {
		q = q.Where("ea.effect = ?", effect)
	}
	var rows []struct {
		effectors.EffectorAction
		SeenAt *time.Time
	}
	if err := q.Scan(&rows).Error; err != nil {
		h.sugar.Errorw("Failed to list effector actions", "error", err)
		return ctx.JSON(http.StatusInternalServerError, api.InternalServerError())
	}

	kind := ctx.QueryParam("kind")
	scheme := ctx.QueryParam("target-scheme")
	freshAfter := h.now().Add(-h.staleAfter)
	type key struct {
		agent uuid.UUID
		name  string
	}
	byKey := map[key]*effectorActionResponse{}
	filtered := map[key]bool{}
	var order []key
	for _, row := range rows {
		k := key{row.AgentID, row.Name}
		if filtered[k] {
			continue
		}
		fresh := row.SeenAt != nil && !row.SeenAt.Before(freshAfter)
		if existing, ok := byKey[k]; ok {
			existing.Instances++
			existing.Fresh = existing.Fresh || fresh
			continue
		}
		// The most recently seen instance's registration decides the filters.
		a := row.EffectorAction
		if kind != "" && !slices.Contains([]string(a.RuleKinds), kind) {
			filtered[k] = true
			continue
		}
		if scheme != "" && !slices.ContainsFunc([]types.EffectorTargetScheme(a.TargetSchemes), func(s types.EffectorTargetScheme) bool { return s.Name == scheme }) {
			filtered[k] = true
			continue
		}
		byKey[k] = &effectorActionResponse{
			Agent: a.AgentID.String(), Name: a.Name, Description: a.Description, Plugin: a.Plugin, Effect: a.Effect,
			RuleKinds: nonNilStrings(a.RuleKinds), Targets: a.Targets.Data(),
			TargetSchemes: append([]types.EffectorTargetScheme{}, a.TargetSchemes...), OnClear: a.OnClear,
			PublishTargets: a.PublishTargets, SupportsExceptions: a.SupportsExceptions,
			Observations: append([]types.EffectorObservationType{}, a.Observations...),
			Fresh:        fresh, Instances: 1,
		}
		order = append(order, k)
	}

	var agentIDs []uuid.UUID
	for _, k := range order {
		agentIDs = append(agentIDs, k.agent)
	}
	names := map[uuid.UUID]string{}
	if len(agentIDs) > 0 {
		var agents []relational.Agent
		if err := h.db.WithContext(ctx.Request().Context()).Select("id", "name").Where("id IN ?", agentIDs).Find(&agents).Error; err != nil {
			h.sugar.Errorw("Failed to load agents", "error", err)
			return ctx.JSON(http.StatusInternalServerError, api.InternalServerError())
		}
		for _, a := range agents {
			names[*a.ID] = a.Name
		}
	}
	out := make([]effectorActionResponse, 0, len(order))
	for _, k := range order {
		name, ok := names[k.agent]
		if !ok {
			continue // the agent was deleted
		}
		a := byKey[k]
		a.AgentName = name
		out = append(out, *a)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].AgentName != out[j].AgentName {
			return strings.ToLower(out[i].AgentName) < strings.ToLower(out[j].AgentName)
		}
		return out[i].Name < out[j].Name
	})
	return ctx.JSON(http.StatusOK, GenericDataListResponse[effectorActionResponse]{Data: out})
}

func nonNilStrings(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
