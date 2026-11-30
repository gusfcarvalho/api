package handler

import (
	"net/http"

	"github.com/compliance-framework/api/internal/api/middleware"
	"github.com/compliance-framework/api/internal/config"
	"github.com/compliance-framework/api/internal/service/rules"
	"github.com/labstack/echo/v5"
	"go.uber.org/zap"
	"gorm.io/gorm"
)

// RulesHandler serves effector rules (docs/effectors/user-interface.md, Routes).
type RulesHandler struct {
	sugar  *zap.SugaredLogger
	db     *gorm.DB
	config *config.Config
	env    *rules.Env
}

// NewRulesHandler builds the handler with the evidence source's CEL environment.
func NewRulesHandler(sugar *zap.SugaredLogger, db *gorm.DB, cfg *config.Config) (*RulesHandler, error) {
	var effectorCfg *config.EffectorConfig
	if cfg != nil {
		effectorCfg = cfg.Effector
	}
	env, err := rules.NewEvidenceEnv(effectorCfg.CostLimit())
	if err != nil {
		return nil, err
	}
	return &RulesHandler{sugar: sugar, db: db, config: cfg, env: env}, nil
}

// Register mounts the rule routes on /rules.
func (h *RulesHandler) Register(g *echo.Group, guard middleware.ResourceGuard) {
	g.GET("/sources", h.Sources, guard.Read())
}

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
