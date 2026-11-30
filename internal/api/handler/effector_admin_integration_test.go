//go:build integration

package handler

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/compliance-framework/api/internal/api"
	"github.com/compliance-framework/api/internal/config"
	"github.com/compliance-framework/api/internal/service/effector"
	"github.com/compliance-framework/api/internal/service/effects"
	"github.com/compliance-framework/api/internal/service/relational"
	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"github.com/compliance-framework/api/internal/service/rules"
	"github.com/compliance-framework/api/internal/tests"
	"github.com/compliance-framework/api/sdk/types"
	"github.com/google/uuid"
	"github.com/stretchr/testify/suite"
	"go.uber.org/zap"
	"gorm.io/datatypes"
)

func TestEffectorAdminApi(t *testing.T) {
	suite.Run(t, new(EffectorAdminApiSuite))
}

// recordingScheduler records the effect engine's jobs.
type recordingScheduler struct {
	mu         sync.Mutex
	deliveries []effects.DeliverArgs
}

func (r *recordingScheduler) EnqueueTick(context.Context, uuid.UUID, time.Time) error { return nil }
func (r *recordingScheduler) EnqueueBackfill(context.Context, uuid.UUID, *uuid.UUID) error {
	return nil
}
func (r *recordingScheduler) EnqueueDeliver(_ context.Context, id uuid.UUID, gen int64) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.deliveries = append(r.deliveries, effects.DeliverArgs{EffectID: id, Generation: gen})
	return nil
}

type EffectorAdminApiSuite struct {
	tests.IntegrationTestSuite
	server    *api.Server
	insecure  *api.Server
	jobs      *recordingEffectorJobs
	scheduler *recordingScheduler
}

func (s *EffectorAdminApiSuite) SetupSuite() {
	s.IntegrationTestSuite.SetupSuite()
	logger := zap.NewNop().Sugar()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	s.Require().NoError(err)
	signer := effector.NewSigner(priv, nil)
	s.jobs = &recordingEffectorJobs{}
	s.scheduler = &recordingScheduler{}
	env, err := rules.NewEvidenceEnv(0)
	s.Require().NoError(err)
	engine := effects.NewEngine(s.DB, env, s.scheduler, time.Hour, logger)
	metrics := api.NewMetricsHandler(context.Background(), logger)
	s.server = api.NewServer(context.Background(), logger, s.Config, metrics)
	RegisterHandlers(s.server, logger, s.DB, s.Config, &APIServices{EffectorSigner: signer, EffectorJobs: s.jobs, RulesLifecycle: engine})

	insecureCfg := *s.Config
	insecureCfg.Effector = &config.EffectorConfig{AllowInsecureWebhooks: true}
	s.insecure = api.NewServer(context.Background(), logger, &insecureCfg, api.NewMetricsHandler(context.Background(), logger))
	RegisterHandlers(s.insecure, logger, s.DB, &insecureCfg, &APIServices{EffectorSigner: signer, EffectorJobs: s.jobs, RulesLifecycle: engine})
}

func (s *EffectorAdminApiSuite) SetupTest() {
	s.Require().NoError(s.Migrator.Refresh())
	s.jobs.reset()
	s.scheduler.mu.Lock()
	s.scheduler.deliveries = nil
	s.scheduler.mu.Unlock()
}

func (s *EffectorAdminApiSuite) doOn(server *api.Server, method, path string, body any) *httptest.ResponseRecorder {
	token, err := s.GetAuthToken()
	s.Require().NoError(err)
	var raw []byte
	if body != nil {
		raw, err = json.Marshal(body)
		s.Require().NoError(err)
	}
	req := httptest.NewRequest(method, path, bytes.NewReader(raw))
	req.Header.Set("Authorization", "Bearer "+*token)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	server.E().ServeHTTP(rec, req)
	return rec
}

func (s *EffectorAdminApiSuite) do(method, path string, body any) *httptest.ResponseRecorder {
	return s.doOn(s.server, method, path, body)
}

func (s *EffectorAdminApiSuite) view(agentID uuid.UUID) effector.AgentEffectorView {
	rec := s.do(http.MethodGet, "/api/admin/agents/"+agentID.String()+"/effector", nil)
	s.Require().Equal(http.StatusOK, rec.Code, rec.Body.String())
	var resp GenericDataResponse[effector.AgentEffectorView]
	s.Require().NoError(json.Unmarshal(rec.Body.Bytes(), &resp))
	return resp.Data
}

func (s *EffectorAdminApiSuite) TestBaseURLAndResync() {
	agent, err := s.CreateAgent("platform-notify")
	s.Require().NoError(err)
	path := "/api/admin/agents/" + agent.ID.String() + "/effector"

	v := s.view(*agent.ID)
	s.Equal(effectors.AgentEffectorNotSet, v.Status)
	s.Equal("platform-notify", v.AgentName)
	s.Len(v.DeliveryKeys, 1)

	// https only, unless insecure webhooks are allowed.
	s.Equal(http.StatusUnprocessableEntity, s.do(http.MethodPut, path, map[string]any{"base-url": "http://agent.local:8080"}).Code)
	s.Equal(http.StatusOK, s.doOn(s.insecure, http.MethodPut, path, map[string]any{"base-url": "http://agent.local:8080"}).Code)
	s.Equal(http.StatusUnprocessableEntity, s.do(http.MethodPut, path, map[string]any{"base-url": "https://agent.example/?q=1"}).Code)
	s.Equal(http.StatusNotFound, s.do(http.MethodPut, "/api/admin/agents/"+uuid.NewString()+"/effector", map[string]any{"base-url": "https://agent.example"}).Code)

	s.jobs.reset()
	rec := s.do(http.MethodPut, path, map[string]any{"base-url": "HTTPS://Agent.Example:443/"})
	s.Require().Equal(http.StatusOK, rec.Code, rec.Body.String())
	v = s.view(*agent.ID)
	s.Equal("https://agent.example", v.BaseURL)
	s.Equal("https://agent.example/v1/webhook", v.WebhookURL)
	s.Equal(effectors.AgentEffectorPendingVerify, v.Status)
	s.Equal(1, s.jobs.verifyCount())

	// Verified, then the same URL again: unchanged. A changed URL resets verification.
	kid := "k1"
	now := time.Now()
	s.Require().NoError(s.DB.Model(&effectors.AgentEffector{}).Where("agent_id = ?", agent.ID).
		Updates(map[string]any{"status": effectors.AgentEffectorReady, "verified_kid": kid, "verified_at": now}).Error)
	s.Equal(http.StatusOK, s.do(http.MethodPut, path, map[string]any{"base-url": "https://agent.example"}).Code)
	s.Equal(effectors.AgentEffectorReady, s.view(*agent.ID).Status)
	s.Equal(http.StatusOK, s.do(http.MethodPut, path, map[string]any{"base-url": "https://agent2.example"}).Code)
	v = s.view(*agent.ID)
	s.Equal(effectors.AgentEffectorPendingVerify, v.Status)
	s.Empty(v.VerifiedKid)
	s.Nil(v.VerifiedAt)

	s.Equal(http.StatusAccepted, s.do(http.MethodPost, path+"/resync", nil).Code)
	s.True(s.view(*agent.ID).ResyncRequested)

	// Instances, actions and rule actions show up.
	instance := uuid.New()
	s.Require().NoError(s.DB.Create(&effectors.AgentEffectorInstance{AgentID: *agent.ID, InstanceID: instance, Revision: 2, Version: "1.9.0", RegisteredAt: now, HeartbeatAt: &now}).Error)
	s.Require().NoError(s.DB.Create(&effectors.EffectorAction{
		AgentID: *agent.ID, InstanceID: instance, Name: "notify-owner", Plugin: "slack", Effect: "notify",
		RuleKinds: datatypes.NewJSONSlice([]string{"state"}), Targets: datatypes.NewJSONType(types.EffectorActionTargets{Include: []string{"slack-user:*"}}),
		TargetSchemes: datatypes.NewJSONSlice([]types.EffectorTargetScheme{{Name: "slack-user"}}),
	}).Error)
	rule := s.seedRule("uses agent", *agent.ID)
	v = s.view(*agent.ID)
	s.Require().Len(v.Instances, 1)
	s.True(v.Instances[0].Fresh)
	s.Require().Len(v.Actions, 1)
	s.Equal("notify-owner", v.Actions[0].Name)
	s.Require().Len(v.UsedBy, 1)
	s.Equal(rule.ID, v.UsedBy[0].RuleID)
}

func (s *EffectorAdminApiSuite) seedRule(name string, agentIDs ...uuid.UUID) effectors.Rule {
	rule := effectors.Rule{Name: name, Source: effectors.SourceEvidence, Kind: effectors.RuleKindState, WhenExpr: "true", Enabled: true}
	for i, id := range agentIDs {
		target := "slack-user:U" + string(rune('A'+i))
		rule.Actions = append(rule.Actions, effectors.RuleAction{AgentID: id, EffectorAction: "notify-owner", TargetIdentity: &target, Status: effectors.RuleActionStatusOK})
	}
	s.Require().NoError(s.DB.Create(&rule).Error)
	return rule
}

func (s *EffectorAdminApiSuite) activeEffect(rule effectors.Rule, action effectors.RuleAction) effectors.Effect {
	now := time.Now()
	e := effectors.Effect{
		RuleID: rule.ID, RuleActionID: action.ID, AgentID: action.AgentID, EffectorAction: action.EffectorAction,
		TargetIdentity: *action.TargetIdentity, State: effectors.EffectStateActive, Generation: 1,
		Transition: types.EffectTransitionActivated, ActiveSince: &now, LastRepeatAt: &now, Held: true,
	}
	s.Require().NoError(s.DB.Create(&e).Error)
	return e
}

func (s *EffectorAdminApiSuite) TestDeleteAgentWithRules() {
	doomed, err := s.CreateAgent("doomed")
	s.Require().NoError(err)
	other, err := s.CreateAgent("other")
	s.Require().NoError(err)
	shared := s.seedRule("shared", *doomed.ID, *other.ID)
	untouched := s.seedRule("untouched", *other.ID)
	doomedEffect := s.activeEffect(shared, shared.Actions[0])
	otherEffect := s.activeEffect(shared, shared.Actions[1])
	untouchedEffect := s.activeEffect(untouched, untouched.Actions[0])
	s.Require().NoError(s.DB.Create(&effectors.AgentEffector{AgentID: *doomed.ID, BaseURL: "https://doomed.example", Status: effectors.AgentEffectorReady}).Error)

	path := "/api/admin/agents/" + doomed.ID.String()
	rec := s.do(http.MethodDelete, path, nil)
	s.Require().Equal(http.StatusConflict, rec.Code, rec.Body.String())
	var body struct {
		Errors struct {
			Rules []effector.RuleRef `json:"rules"`
		} `json:"errors"`
	}
	s.Require().NoError(json.Unmarshal(rec.Body.Bytes(), &body))
	s.Equal([]effector.RuleRef{{ID: shared.ID, Name: "shared"}}, body.Errors.Rules)

	rec = s.do(http.MethodDelete, path+"?confirm=delete-rules", nil)
	s.Require().Equal(http.StatusNoContent, rec.Code, rec.Body.String())

	var count int64
	s.Require().NoError(s.DB.Model(&effectors.Rule{}).Where("id = ?", shared.ID).Count(&count).Error)
	s.Zero(count, "the shared rule is deleted")
	s.Require().NoError(s.DB.Model(&effectors.Effect{}).Where("id = ?", doomedEffect.ID).Count(&count).Error)
	s.Zero(count, "the agent's own effects are dropped")
	s.Require().NoError(s.DB.Model(&effectors.AgentEffector{}).Where("agent_id = ?", doomed.ID).Count(&count).Error)
	s.Zero(count)

	var cleared effectors.Effect
	s.Require().NoError(s.DB.First(&cleared, "id = ?", otherEffect.ID).Error)
	s.Equal(effectors.EffectStateInactive, cleared.State)
	s.Equal(effects.TransitionRemoved, cleared.Transition)
	s.Equal(int64(2), cleared.Generation)
	s.Equal([]effects.DeliverArgs{{EffectID: otherEffect.ID, Generation: 2}}, s.scheduler.deliveries)

	var kept effectors.Effect
	s.Require().NoError(s.DB.First(&kept, "id = ?", untouchedEffect.ID).Error)
	s.Equal(effectors.EffectStateActive, kept.State)

	var deleted relational.Agent
	s.Require().NoError(s.DB.Unscoped().First(&deleted, "id = ?", doomed.ID).Error)
	s.False(deleted.IsActive)

	// An agent no rule uses is deleted without confirmation.
	lone, err := s.CreateAgent("lone")
	s.Require().NoError(err)
	s.Equal(http.StatusNoContent, s.do(http.MethodDelete, "/api/admin/agents/"+lone.ID.String(), nil).Code)
}

func (s *EffectorAdminApiSuite) TestRedeliver() {
	agent, err := s.CreateAgent("notify")
	s.Require().NoError(err)
	rule := s.seedRule("r", *agent.ID)
	e := s.activeEffect(rule, rule.Actions[0])

	rec := s.do(http.MethodPost, "/api/effects/"+e.ID.String()+"/redeliver", nil)
	s.Require().Equal(http.StatusOK, rec.Code, rec.Body.String())
	var resp GenericDataResponse[effectResponse]
	s.Require().NoError(json.Unmarshal(rec.Body.Bytes(), &resp))
	s.Equal(int64(2), resp.Data.Generation)
	s.Equal(effects.TransitionRedelivered, resp.Data.Transition)
	s.Equal(effectors.EffectStateActive, resp.Data.State)
	s.Equal([]effectsDeliverCall{{e.ID, 2}}, s.jobs.deliveries)

	var history []effectors.EffectHistory
	s.Require().NoError(s.DB.Where("effect_id = ?", e.ID).Find(&history).Error)
	s.Require().Len(history, 1)
	s.Equal(effects.TransitionRedelivered, history[0].Transition)

	s.Require().NoError(s.DB.Model(&effectors.Effect{}).Where("id = ?", e.ID).Update("state", effectors.EffectStateInactive).Error)
	s.Equal(http.StatusConflict, s.do(http.MethodPost, "/api/effects/"+e.ID.String()+"/redeliver", nil).Code)
	s.Equal(http.StatusNotFound, s.do(http.MethodPost, "/api/effects/"+uuid.NewString()+"/redeliver", nil).Code)
}

func (s *EffectorAdminApiSuite) deliverRows(processed bool) []effectors.DomainEvent {
	var rows []effectors.DomainEvent
	q := s.DB.Where("source = ? AND kind = ?", effectors.SourceEngine, effectors.DomainEventEffectDeliver)
	if processed {
		q = q.Where("processed_at IS NOT NULL")
	} else {
		q = q.Where("processed_at IS NULL")
	}
	s.Require().NoError(q.Find(&rows).Error)
	return rows
}

// A redelivery's new generation is written with its delivery: when enqueuing it fails, the
// outbox row stays for the dispatcher.
func (s *EffectorAdminApiSuite) TestRedeliverIsDurable() {
	agent, err := s.CreateAgent("notify")
	s.Require().NoError(err)
	rule := s.seedRule("r", *agent.ID)
	e := s.activeEffect(rule, rule.Actions[0])

	s.Require().Equal(http.StatusOK, s.do(http.MethodPost, "/api/effects/"+e.ID.String()+"/redeliver", nil).Code)
	s.Len(s.deliverRows(true), 1, "enqueued: the row is processed")
	s.Empty(s.deliverRows(false))

	s.jobs.mu.Lock()
	s.jobs.failDeliver = true
	s.jobs.mu.Unlock()
	rec := s.do(http.MethodPost, "/api/effects/"+e.ID.String()+"/redeliver", nil)
	s.Require().Equal(http.StatusOK, rec.Code, rec.Body.String())
	pending := s.deliverRows(false)
	s.Require().Len(pending, 1)
	s.Equal(e.ID, pending[0].SubjectID)
	var payload effects.DeliverPayload
	s.Require().NoError(json.Unmarshal(pending[0].Payload, &payload))
	s.Equal(int64(3), payload.Generation)
}

func (s *EffectorAdminApiSuite) TestRuleEffectsArePaginated() {
	agent, err := s.CreateAgent("notify")
	s.Require().NoError(err)
	rule := s.seedRule("r", *agent.ID)
	for i := range 3 {
		s.Require().NoError(s.DB.Create(&effectors.Effect{
			RuleID: rule.ID, RuleActionID: rule.Actions[0].ID, AgentID: *agent.ID, EffectorAction: "notify-owner",
			TargetIdentity: "slack-user:UP" + string(rune('A'+i)), State: effectors.EffectStateInactive,
		}).Error)
	}
	rec := s.do(http.MethodGet, "/api/rules/"+rule.ID.String()+"/effects?page=2&limit=2", nil)
	s.Require().Equal(http.StatusOK, rec.Code, rec.Body.String())
	var page struct {
		Data       []effectResponse `json:"data"`
		Total      int64            `json:"total"`
		Page       int              `json:"page"`
		Limit      int              `json:"limit"`
		TotalPages int              `json:"totalPages"`
	}
	s.Require().NoError(json.Unmarshal(rec.Body.Bytes(), &page))
	s.Len(page.Data, 1)
	s.Equal(int64(3), page.Total)
	s.Equal(2, page.Page)
	s.Equal(2, page.TotalPages)
	s.Equal(http.StatusBadRequest, s.do(http.MethodGet, "/api/rules/"+rule.ID.String()+"/effects?page=0", nil).Code)
}
