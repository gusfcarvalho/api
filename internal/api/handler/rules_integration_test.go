//go:build integration

package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/compliance-framework/api/internal/api"
	"github.com/compliance-framework/api/internal/api/middleware"
	"github.com/compliance-framework/api/internal/authz"
	"github.com/compliance-framework/api/internal/service/relational"
	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"github.com/compliance-framework/api/internal/service/rules"
	"github.com/compliance-framework/api/internal/tests"
	"github.com/compliance-framework/api/sdk/types"
	oscalTypes_1_1_3 "github.com/defenseunicorns/go-oscal/src/types/oscal-1-1-3"
	"github.com/google/uuid"
	"github.com/stretchr/testify/suite"
	"go.uber.org/zap"
	"gorm.io/datatypes"
	"gorm.io/gorm"
)

func TestRulesApi(t *testing.T) {
	suite.Run(t, new(RulesApiIntegrationSuite))
}

// recordingLifecycle records the rule changes the handler applies.
type recordingLifecycle struct {
	mu      sync.Mutex
	changes []rules.Change
	after   int
}

func (l *recordingLifecycle) Apply(_ context.Context, _ *gorm.DB, change rules.Change) (rules.AfterCommit, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.changes = append(l.changes, change)
	return func(context.Context) error {
		l.mu.Lock()
		defer l.mu.Unlock()
		l.after++
		return nil
	}, nil
}

func (l *recordingLifecycle) kinds() []rules.ChangeKind {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := []rules.ChangeKind{}
	for _, c := range l.changes {
		out = append(out, c.Kind)
	}
	return out
}

func (l *recordingLifecycle) reset() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.changes, l.after = nil, 0
}

// denyEvidenceRead allows everything except type-level evidence read.
type denyEvidenceRead struct{}

func (denyEvidenceRead) Evaluate(_ context.Context, _ authz.Subject, action string, r authz.Resource, _ map[string]any) (authz.Decision, error) {
	return authz.Decision{Allow: r.Type != authz.ResourceEvidence || action != authz.ActionRead}, nil
}

func (d denyEvidenceRead) Evaluations(ctx context.Context, reqs []authz.EvalRequest) ([]authz.Decision, error) {
	out := make([]authz.Decision, len(reqs))
	for i, r := range reqs {
		out[i], _ = d.Evaluate(ctx, r.Subject, r.Action, r.Resource, r.Context)
	}
	return out, nil
}

type assertErr string

func (e assertErr) Error() string { return string(e) }

type RulesApiIntegrationSuite struct {
	tests.IntegrationTestSuite
	server    *api.Server
	logger    *zap.SugaredLogger
	lifecycle *recordingLifecycle
	agent     *relational.Agent
}

func (suite *RulesApiIntegrationSuite) SetupSuite() {
	suite.IntegrationTestSuite.SetupSuite()
	logger, _ := zap.NewDevelopment()
	suite.logger = logger.Sugar()
	suite.lifecycle = &recordingLifecycle{}
	metrics := api.NewMetricsHandler(context.Background(), suite.logger)
	suite.server = api.NewServer(context.Background(), suite.logger, suite.Config, metrics)
	RegisterHandlers(suite.server, suite.logger, suite.DB, suite.Config, &APIServices{RulesLifecycle: suite.lifecycle})
}

func (suite *RulesApiIntegrationSuite) SetupTest() {
	suite.Require().NoError(suite.Migrator.Refresh())
	suite.lifecycle.reset()
	suite.agent = suite.registerAgent("platform-notify", time.Now())
}

// registerAgent creates an agent whose instance (seen at seenAt) registered notify-owner
// (slack-user and slack-channel, state rules) and block-repo (event rules only).
func (suite *RulesApiIntegrationSuite) registerAgent(name string, seenAt time.Time) *relational.Agent {
	agent, err := suite.CreateAgent(name)
	suite.Require().NoError(err)
	instance := uuid.New()
	suite.Require().NoError(suite.DB.Create(&effectors.AgentEffectorInstance{AgentID: *agent.ID, InstanceID: instance, RegisteredAt: seenAt, HeartbeatAt: &seenAt}).Error)
	actions := []effectors.EffectorAction{
		{
			AgentID: *agent.ID, InstanceID: instance, Name: "notify-owner", Plugin: "slack", Effect: "notify",
			RuleKinds:      datatypes.NewJSONSlice([]string{"state"}),
			Targets:        datatypes.NewJSONType(types.EffectorActionTargets{Include: []string{"slack-user:*", "slack-channel:#platform*"}, Exclude: []string{"slack-user:UBOT"}}),
			TargetSchemes:  datatypes.NewJSONSlice([]types.EffectorTargetScheme{{Name: "slack-user", ValuePattern: "U[A-Z0-9]+", Description: "Slack user ID"}, {Name: "slack-channel", ValuePattern: "#[a-z0-9-]+"}, {Name: "slack-group"}}),
			ParamsSchema:   datatypes.JSON(notifyOwnerSchema),
			ParamsDefaults: datatypes.JSON(`{"layout":"short"}`),
			ParamsLocked:   datatypes.JSON(`["layout"]`),
		},
		{
			AgentID: *agent.ID, InstanceID: instance, Name: "block-repo", Plugin: "github", Effect: "block",
			RuleKinds:     datatypes.NewJSONSlice([]string{"event"}),
			Targets:       datatypes.NewJSONType(types.EffectorActionTargets{Include: []string{"github-repo:**"}}),
			TargetSchemes: datatypes.NewJSONSlice([]types.EffectorTargetScheme{{Name: "github-repo", ValuePattern: ".+"}}),
		},
	}
	suite.Require().NoError(suite.DB.Create(&actions).Error)
	return agent
}

// notifyOwnerSchema is notify-owner's parameter schema; its operator defaults layout to short
// and locks it.
const notifyOwnerSchema = `{"type":"object","properties":{
	"layout":{"type":"string","enum":["short","detailed"],"default":"detailed"},
	"mention":{"type":"boolean","default":false},
	"on":{"type":"object","properties":{"repeated":{"type":"object","properties":{"text":{"type":"string","format":"template","maxLength":50}}}}}}}`

func (suite *RulesApiIntegrationSuite) seedEvidence(owner, status string) uuid.UUID {
	stream := uuid.New()
	labels := []relational.Labels{{Name: "team", Value: "payments"}}
	if owner != "" {
		labels = append(labels, relational.Labels{Name: "owner", Value: owner})
	}
	now := time.Now().UTC()
	suite.Require().NoError(suite.DB.Create(&relational.Evidence{
		UUID: stream, Title: "check " + owner, Start: now.Add(-time.Minute), End: now,
		Status: datatypes.NewJSONType(oscalTypes_1_1_3.ObjectiveStatus{State: status}),
		Labels: labels,
	}).Error)
	return stream
}

func (suite *RulesApiIntegrationSuite) doOn(server *api.Server, method, path string, body any) *httptest.ResponseRecorder {
	token, err := suite.GetAuthToken()
	suite.Require().NoError(err)
	var raw []byte
	if body != nil {
		raw, err = json.Marshal(body)
		suite.Require().NoError(err)
	}
	req := httptest.NewRequest(method, path, bytes.NewReader(raw))
	req.Header.Set("Authorization", "Bearer "+*token)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	server.E().ServeHTTP(rec, req)
	return rec
}

func (suite *RulesApiIntegrationSuite) do(method, path string, body any) *httptest.ResponseRecorder {
	return suite.doOn(suite.server, method, path, body)
}

func decodeData[T any](suite *RulesApiIntegrationSuite, rec *httptest.ResponseRecorder) T {
	var resp GenericDataResponse[T]
	suite.Require().NoError(json.Unmarshal(rec.Body.Bytes(), &resp), rec.Body.String())
	return resp.Data
}

func (suite *RulesApiIntegrationSuite) errorsOf(rec *httptest.ResponseRecorder) map[string]any {
	var e api.Error
	suite.Require().NoError(json.Unmarshal(rec.Body.Bytes(), &e), rec.Body.String())
	return e.Errors
}

func (suite *RulesApiIntegrationSuite) validRule() map[string]any {
	return map[string]any{
		"name": "Failing evidence notifies its owner",
		"trigger": map[string]any{
			"source": "evidence",
			"when":   `"owner" in subject.labels && subject.status == "not-satisfied"`,
			"for":    "15m",
		},
		"actions": []any{
			map[string]any{
				"effector":    map[string]any{"agent": "platform-notify", "action": "notify-owner"},
				"target":      map[string]any{"expr": `"slack-user:" + subject.labels["owner"]`},
				"repeat":      "1d",
				"max-repeats": 3,
			},
			map[string]any{
				"effector": map[string]any{"agent": suite.agent.ID.String(), "action": "notify-owner"},
				"target":   map[string]any{"identity": "slack-channel:#platform"},
				"delay":    "7d",
			},
		},
	}
}

func ruleAction(r map[string]any, i int) map[string]any {
	return r["actions"].([]any)[i].(map[string]any)
}

func (suite *RulesApiIntegrationSuite) createRule() ruleResponse {
	rec := suite.do("POST", "/api/rules", suite.validRule())
	suite.Require().Equal(201, rec.Code, rec.Body.String())
	return decodeData[ruleResponse](suite, rec)
}

func (suite *RulesApiIntegrationSuite) TestSources() {
	rec := suite.do("GET", "/api/rules/sources", nil)
	suite.Require().Equal(200, rec.Code, rec.Body.String())
	var resp GenericDataListResponse[rules.Source]
	suite.Require().NoError(json.Unmarshal(rec.Body.Bytes(), &resp))
	suite.Require().Len(resp.Data, 1)
	suite.Equal("evidence", resp.Data[0].Name)
	suite.Equal([]string{"state"}, resp.Data[0].Kinds)
	suite.NotEmpty(resp.Data[0].Types)
}

func (suite *RulesApiIntegrationSuite) TestSourcesNeedsAuth() {
	req := httptest.NewRequest("GET", "/api/rules/sources", nil)
	rec := httptest.NewRecorder()
	suite.server.E().ServeHTTP(rec, req)
	suite.Equal(401, rec.Code)
}

func (suite *RulesApiIntegrationSuite) TestCreateAndGet() {
	rule := suite.createRule()
	suite.NotEqual(uuid.Nil, rule.ID)
	suite.True(rule.Enabled, "rules are enabled unless saved disabled")
	suite.Equal("state", rule.Trigger.Kind)
	suite.Equal("15m", rule.Trigger.For)
	suite.Require().Len(rule.Actions, 2)
	suite.Equal(suite.agent.ID.String(), rule.Actions[0].Effector.Agent, "agents are stored by ID")
	suite.Equal("platform-notify", rule.Actions[0].Effector.AgentName)
	suite.Equal("1d", rule.Actions[0].Repeat)
	suite.Equal(3, rule.Actions[0].MaxRepeats)
	suite.Equal("7d", rule.Actions[1].Delay)
	suite.Equal("ok", rule.Actions[0].Status)
	suite.Require().Len(rule.Warnings, 1, "the target's owner lookup is unguarded")
	suite.Contains(rule.Warnings[0], `"owner" in subject.labels`)
	suite.Equal([]rules.ChangeKind{rules.RuleCreated}, suite.lifecycle.kinds())
	suite.Equal(1, suite.lifecycle.after)

	// Errors recorded at evaluation show on the rule, one row per (rule, action, subject).
	subject := uuid.New()
	suite.Require().NoError(rules.RecordError(suite.DB, rule.ID, &rule.Actions[0].ID, subject, "x", assertErr("no such key: owner"), time.Now()))
	suite.Require().NoError(rules.RecordError(suite.DB, rule.ID, &rule.Actions[0].ID, subject, "x", assertErr("no such key: owner"), time.Now()))
	suite.Require().NoError(rules.RecordError(suite.DB, rule.ID, nil, subject, "w", assertErr("when failed"), time.Now()))

	rec := suite.do("GET", "/api/rules/"+rule.ID.String(), nil)
	suite.Require().Equal(200, rec.Code, rec.Body.String())
	got := decodeData[ruleResponse](suite, rec)
	suite.Equal(rule.ID, got.ID)
	suite.Len(got.Actions, 2)
	suite.Require().Len(got.Errors, 2)
	counts := map[bool]int64{}
	for _, e := range got.Errors {
		counts[e.RuleActionID == nil] = e.Count
	}
	suite.Equal(int64(2), counts[false])
	suite.Equal(int64(1), counts[true])

	var listed GenericDataListResponse[ruleResponse]
	list := suite.do("GET", "/api/rules?enabled=true", nil)
	suite.Require().Equal(200, list.Code)
	suite.Require().NoError(json.Unmarshal(list.Body.Bytes(), &listed))
	suite.Len(listed.Data, 1)
	none := suite.do("GET", "/api/rules?enabled=false", nil)
	suite.Require().NoError(json.Unmarshal(none.Body.Bytes(), &listed))
	suite.Empty(listed.Data)
}

func (suite *RulesApiIntegrationSuite) TestListIsPaginated() {
	for range 3 {
		rec := suite.do("POST", "/api/rules", suite.validRule())
		suite.Require().Equal(201, rec.Code, rec.Body.String())
	}
	rec := suite.do("GET", "/api/rules?page=1&limit=2", nil)
	suite.Require().Equal(200, rec.Code, rec.Body.String())
	var page struct {
		Data  []ruleResponse `json:"data"`
		Total int64          `json:"total"`
		Limit int            `json:"limit"`
	}
	suite.Require().NoError(json.Unmarshal(rec.Body.Bytes(), &page))
	suite.Len(page.Data, 2)
	suite.Equal(int64(3), page.Total)
	suite.Equal(2, page.Limit)
	suite.NotEmpty(page.Data[0].Actions, "actions are loaded for the page")
	suite.Equal(400, suite.do("GET", "/api/rules?limit=x", nil).Code)
}

func (suite *RulesApiIntegrationSuite) TestCreateDisabledDoesNotEvaluate() {
	body := suite.validRule()
	body["enabled"] = false
	rec := suite.do("POST", "/api/rules", body)
	suite.Require().Equal(201, rec.Code, rec.Body.String())
	suite.False(decodeData[ruleResponse](suite, rec).Enabled)
	suite.Empty(suite.lifecycle.kinds())
}

func (suite *RulesApiIntegrationSuite) TestValidation() {
	cases := []struct {
		name  string
		edit  func(r map[string]any)
		field string
		want  string
	}{
		{"unknown field", func(r map[string]any) { r["trigger"].(map[string]any)["when"] = `subject.staus == "x"` }, "trigger.when", "undefined field 'staus'"},
		{"when not bool", func(r map[string]any) { r["trigger"].(map[string]any)["when"] = `subject.title` }, "trigger.when", "expected bool"},
		{"unknown source", func(r map[string]any) { r["trigger"].(map[string]any)["source"] = "risk" }, "trigger.source", "unknown source"},
		{"event rule", func(r map[string]any) { r["trigger"].(map[string]any)["on"] = []string{"evidence.status-changed"} }, "trigger.on", "no event rules"},
		{"bad for", func(r map[string]any) { r["trigger"].(map[string]any)["for"] = "soon" }, "trigger.for", "invalid duration"},
		{"no name", func(r map[string]any) { r["name"] = "" }, "name", "required"},
		{"target type", func(r map[string]any) { ruleAction(r, 0)["target"] = map[string]any{"expr": `subject.labels`} }, "actions[0].target.expr", "expected string or list(string)"},
		{"unknown agent", func(r map[string]any) {
			ruleAction(r, 0)["effector"] = map[string]any{"agent": "platform-gihub", "action": "notify-owner"}
		}, "actions[0].effector.agent", "no active agent named"},
		{"unknown action", func(r map[string]any) {
			ruleAction(r, 0)["effector"] = map[string]any{"agent": "platform-notify", "action": "apply"}
		}, "actions[0].effector.action", `has no effector action "apply"`},
		{"wrong kind", func(r map[string]any) {
			ruleAction(r, 1)["effector"] = map[string]any{"agent": "platform-notify", "action": "block-repo"}
		}, "actions[1].effector.action", "only registered event rules"},
		{"identity format", func(r map[string]any) { ruleAction(r, 1)["target"] = map[string]any{"identity": "slack-user:alice"} }, "actions[1].target.identity", "must match U[A-Z0-9]+ (Slack user ID)"},
		{"identity scheme", func(r map[string]any) { ruleAction(r, 1)["target"] = map[string]any{"identity": "github-repo:x"} }, "actions[1].target.identity", "isn't one of the schemes"},
		{"identity excluded", func(r map[string]any) { ruleAction(r, 1)["target"] = map[string]any{"identity": "slack-user:UBOT"} }, "actions[1].target.identity", "isn't allowed"},
		{"identity grammar", func(r map[string]any) { ruleAction(r, 1)["target"] = map[string]any{"identity": "no-colon"} }, "actions[1].target.identity", "missing ':'"},
		{"both targets", func(r map[string]any) {
			ruleAction(r, 1)["target"] = map[string]any{"identity": "slack-channel:#platform", "expr": `"x"`}
		}, "actions[1].target", "not both"},
		{"no target", func(r map[string]any) { ruleAction(r, 1)["target"] = map[string]any{} }, "actions[1].target", "required"},
		{"max repeats needs repeat", func(r map[string]any) { ruleAction(r, 1)["max-repeats"] = 2 }, "actions[1].max-repeats", "needs repeat"},
	}
	for _, tc := range cases {
		suite.Run(tc.name, func() {
			body := suite.validRule()
			tc.edit(body)
			rec := suite.do("POST", "/api/rules", body)
			suite.Require().Equal(422, rec.Code, rec.Body.String())
			errs := suite.errorsOf(rec)
			suite.Require().Contains(errs, tc.field, rec.Body.String())
			suite.Contains(errs[tc.field], tc.want)
		})
	}
	var count int64
	suite.Require().NoError(suite.DB.Model(&effectors.Rule{}).Count(&count).Error)
	suite.Zero(count)
}

func (suite *RulesApiIntegrationSuite) TestAmbiguousAgentName() {
	suite.registerAgent("platform-notify", time.Now())
	rec := suite.do("POST", "/api/rules", suite.validRule())
	suite.Require().Equal(422, rec.Code, rec.Body.String())
	suite.Contains(suite.errorsOf(rec)["actions[0].effector.agent"], "several active agents")
}

func (suite *RulesApiIntegrationSuite) TestStaleAgentSavesDegraded() {
	stale := suite.registerAgent("stale-notify", time.Now().Add(-time.Hour))
	body := suite.validRule()
	body["actions"] = []any{map[string]any{
		"effector": map[string]any{"agent": stale.ID.String(), "action": "notify-owner"},
		"target":   map[string]any{"identity": "slack-channel:#platform"},
	}}
	rec := suite.do("POST", "/api/rules", body)
	suite.Require().Equal(201, rec.Code, rec.Body.String())
	rule := decodeData[ruleResponse](suite, rec)
	suite.Equal("degraded", rule.Actions[0].Status)
	suite.Contains(rule.Warnings[len(rule.Warnings)-1], "no fresh instance")
}

func (suite *RulesApiIntegrationSuite) TestSourceReadIsRequired() {
	metrics := api.NewMetricsHandler(context.Background(), suite.logger)
	server := api.NewServer(context.Background(), suite.logger, suite.Config, metrics)
	pep := middleware.NewPEP(denyEvidenceRead{}, authz.FailClosed, suite.logger)
	RegisterHandlers(server, suite.logger, suite.DB, suite.Config, &APIServices{PEP: pep})

	rec := suite.doOn(server, "POST", "/api/rules", suite.validRule())
	suite.Require().Equal(403, rec.Code, rec.Body.String())
	suite.Contains(rec.Body.String(), "evidence:read")

	rule := suite.createRule()
	upd := suite.doOn(server, "PUT", "/api/rules/"+rule.ID.String(), map[string]any{"name": "x", "trigger": map[string]any{"when": "true"}})
	suite.Equal(403, upd.Code, upd.Body.String())
	suite.Equal(403, suite.doOn(server, "PUT", "/api/rules/"+rule.ID.String()+"/enabled", map[string]any{"enabled": false}).Code)
	suite.Equal(403, suite.doOn(server, "POST", "/api/rules/preview", suite.validRule()).Code)
	suite.Equal(403, suite.doOn(server, "POST", "/api/rules/"+rule.ID.String()+"/actions", ruleAction(suite.validRule(), 1)).Code)
	// Reading and deleting don't need the source.
	suite.Equal(200, suite.doOn(server, "GET", "/api/rules/"+rule.ID.String(), nil).Code)
	suite.Equal(204, suite.doOn(server, "DELETE", "/api/rules/"+rule.ID.String(), nil).Code)
}

func (suite *RulesApiIntegrationSuite) TestUpdateTrigger() {
	rule := suite.createRule()
	suite.Require().NoError(rules.RecordError(suite.DB, rule.ID, nil, uuid.New(), "w", assertErr("e"), time.Now()))
	suite.lifecycle.reset()
	path := "/api/rules/" + rule.ID.String()

	// Name only: no re-evaluation, errors kept.
	rec := suite.do("PUT", path, map[string]any{"name": "renamed", "trigger": map[string]any{"when": rule.Trigger.When, "for": "15m"}})
	suite.Require().Equal(200, rec.Code, rec.Body.String())
	suite.Equal("renamed", decodeData[ruleResponse](suite, rec).Name)
	suite.Empty(suite.lifecycle.kinds())

	// when changes: re-evaluated, its errors cleared.
	rec = suite.do("PUT", path, map[string]any{"name": "renamed", "trigger": map[string]any{"when": `subject.status == "not-satisfied"`}})
	suite.Require().Equal(200, rec.Code, rec.Body.String())
	got := decodeData[ruleResponse](suite, rec)
	suite.Equal(`subject.status == "not-satisfied"`, got.Trigger.When)
	suite.Equal("", got.Trigger.For)
	suite.Len(got.Actions, 2, "actions are untouched")
	suite.Equal([]rules.ChangeKind{rules.RuleTriggerChanged}, suite.lifecycle.kinds())
	var errs int64
	suite.Require().NoError(suite.DB.Model(&effectors.RuleError{}).Count(&errs).Error)
	suite.Zero(errs)

	suite.Equal(422, suite.do("PUT", path, map[string]any{"name": "x", "trigger": map[string]any{"source": "risk", "when": "true"}}).Code)
	suite.Equal(404, suite.do("PUT", "/api/rules/"+uuid.NewString(), map[string]any{"name": "x", "trigger": map[string]any{"when": "true"}}).Code)
}

func (suite *RulesApiIntegrationSuite) TestEnableDisableAndDelete() {
	rule := suite.createRule()
	suite.lifecycle.reset()
	path := "/api/rules/" + rule.ID.String()

	rec := suite.do("PUT", path+"/enabled", map[string]any{"enabled": false})
	suite.Require().Equal(200, rec.Code, rec.Body.String())
	suite.False(decodeData[ruleResponse](suite, rec).Enabled)
	// Same state again: nothing to do.
	suite.Require().Equal(200, suite.do("PUT", path+"/enabled", map[string]any{"enabled": false}).Code)
	rec = suite.do("PUT", path+"/enabled", map[string]any{"enabled": true})
	suite.True(decodeData[ruleResponse](suite, rec).Enabled)
	suite.Equal([]rules.ChangeKind{rules.RuleDisabled, rules.RuleEnabled}, suite.lifecycle.kinds())

	suite.Require().Equal(204, suite.do("DELETE", path, nil).Code)
	suite.Equal(404, suite.do("GET", path, nil).Code)
	suite.Equal(rules.RuleDeleted, suite.lifecycle.kinds()[2])
	// Soft-deleted, so removed effects can still be delivered.
	var count int64
	suite.Require().NoError(suite.DB.Unscoped().Model(&effectors.RuleAction{}).Where("rule_id = ? AND deleted_at IS NOT NULL", rule.ID).Count(&count).Error)
	suite.Equal(int64(2), count)
}

func (suite *RulesApiIntegrationSuite) TestActions() {
	rule := suite.createRule()
	suite.lifecycle.reset()
	base := "/api/rules/" + rule.ID.String() + "/actions"
	fixed := func(agent, identity string, extra map[string]any) map[string]any {
		body := map[string]any{
			"effector": map[string]any{"agent": agent, "action": "notify-owner"},
			"target":   map[string]any{"identity": identity},
		}
		for k, v := range extra {
			body[k] = v
		}
		return body
	}

	rec := suite.do("POST", base, fixed("platform-notify", "slack-channel:#platform-alerts", nil))
	suite.Require().Equal(201, rec.Code, rec.Body.String())
	created := decodeData[ruleActionResponse](suite, rec)
	suite.NotEqual(uuid.Nil, created.ID)
	one := base + "/" + created.ID.String()

	rec = suite.do("GET", one, nil)
	suite.Require().Equal(200, rec.Code)
	suite.Equal("slack-channel:#platform-alerts", decodeData[ruleActionResponse](suite, rec).Target.Identity)

	// A timing change re-evaluates the action; the ID stays.
	rec = suite.do("PUT", one, fixed("platform-notify", "slack-channel:#platform-alerts", map[string]any{"repeat": "24h"}))
	suite.Require().Equal(200, rec.Code, rec.Body.String())
	updated := decodeData[ruleActionResponse](suite, rec)
	suite.Equal(created.ID, updated.ID)
	suite.Equal("1d", updated.Repeat)

	// Repointing to another agent.
	other := suite.registerAgent("eu-notify", time.Now())
	rec = suite.do("PUT", one, fixed(other.ID.String(), "slack-channel:#platform-alerts", nil))
	suite.Require().Equal(200, rec.Code, rec.Body.String())
	suite.Equal("eu-notify", decodeData[ruleActionResponse](suite, rec).Effector.AgentName)

	// Nothing changed: no lifecycle call.
	suite.Require().Equal(200, suite.do("PUT", one, fixed(other.ID.String(), "slack-channel:#platform-alerts", nil)).Code)
	suite.Equal(422, suite.do("PUT", one, fixed(other.ID.String(), "slack-channel:#random", nil)).Code)

	suite.Require().Equal(204, suite.do("DELETE", one, nil).Code)
	suite.Equal(404, suite.do("GET", one, nil).Code)
	suite.Equal([]rules.ChangeKind{rules.ActionCreated, rules.ActionChanged, rules.ActionRepointed, rules.ActionDeleted}, suite.lifecycle.kinds())
	suite.Equal(404, suite.do("GET", base+"/"+uuid.NewString(), nil).Code)
	suite.Equal(400, suite.do("GET", base+"/not-a-uuid", nil).Code)
}

func (suite *RulesApiIntegrationSuite) lastChange() rules.Change {
	suite.lifecycle.mu.Lock()
	defer suite.lifecycle.mu.Unlock()
	suite.Require().NotEmpty(suite.lifecycle.changes)
	return suite.lifecycle.changes[len(suite.lifecycle.changes)-1]
}

func (suite *RulesApiIntegrationSuite) TestActionParams() {
	// Saved with the rule, rendered back; an action without params renders {}.
	body := suite.validRule()
	ruleAction(body, 0)["params"] = map[string]any{"mention": true, "on": map[string]any{"repeated": map[string]any{"text": "Still failing: {{.Subject.Title}}"}}}
	rec := suite.do("POST", "/api/rules", body)
	suite.Require().Equal(201, rec.Code, rec.Body.String())
	rule := decodeData[ruleResponse](suite, rec)
	suite.Equal(map[string]any{"mention": true, "on": map[string]any{"repeated": map[string]any{"text": "Still failing: {{.Subject.Title}}"}}}, rule.Actions[0].Params)
	suite.Equal(map[string]any{}, rule.Actions[1].Params)
	var stored effectors.RuleAction
	suite.Require().NoError(suite.DB.First(&stored, "id = ?", rule.Actions[1].ID).Error)
	suite.Nil(stored.Params, "no params are stored as null")

	// Invalid params on rule create: 422 with a field per failing path.
	bad := suite.validRule()
	ruleAction(bad, 0)["params"] = map[string]any{
		"layout": "detailed", "colour": "red", "mention": "yes",
		"on": map[string]any{"repeated": map[string]any{"text": strings.Repeat("x", 51)}},
	}
	rec = suite.do("POST", "/api/rules", bad)
	suite.Require().Equal(422, rec.Code, rec.Body.String())
	errs := suite.errorsOf(rec)
	suite.Contains(errs["actions[0].params.layout"], "locked by the operator")
	suite.Contains(errs["actions[0].params.colour"], "unknown parameter")
	suite.Contains(errs["actions[0].params.mention"], "must be a boolean")
	suite.Contains(errs["actions[0].params.on.repeated.text"], "at most 50")
	suite.Len(errs, 4)

	// Adding an action: the same checks, without the actions[i] prefix.
	base := "/api/rules/" + rule.ID.String() + "/actions"
	action := func(params map[string]any, extra map[string]any) map[string]any {
		body := map[string]any{
			"effector": map[string]any{"agent": "platform-notify", "action": "notify-owner"},
			"target":   map[string]any{"identity": "slack-channel:#platform"},
		}
		if params != nil {
			body["params"] = params
		}
		for k, v := range extra {
			body[k] = v
		}
		return body
	}
	rec = suite.do("POST", base, action(map[string]any{"on": map[string]any{"cleared": map[string]any{}}}, nil))
	suite.Require().Equal(422, rec.Code, rec.Body.String())
	suite.Contains(suite.errorsOf(rec)["params.on.cleared"], "unknown parameter")

	rec = suite.do("POST", base, action(map[string]any{"mention": true}, nil))
	suite.Require().Equal(201, rec.Code, rec.Body.String())
	one := base + "/" + decodeData[ruleActionResponse](suite, rec).ID.String()

	// Only params change: the action's effects are redelivered, not re-evaluated.
	suite.lifecycle.reset()
	rec = suite.do("PUT", one, action(map[string]any{"mention": false}, nil))
	suite.Require().Equal(200, rec.Code, rec.Body.String())
	suite.Equal(map[string]any{"mention": false}, decodeData[ruleActionResponse](suite, rec).Params)
	change := suite.lastChange()
	suite.Equal(rules.ActionParamsChanged, change.Kind)
	suite.True(change.ParamsChanged)

	// The same params again: nothing to apply.
	suite.lifecycle.reset()
	suite.Require().Equal(200, suite.do("PUT", one, action(map[string]any{"mention": false}, nil)).Code)
	suite.Empty(suite.lifecycle.kinds())

	// Params and timing: re-evaluated, and flagged for redelivery.
	rec = suite.do("PUT", one, action(map[string]any{"mention": true}, map[string]any{"delay": "1h"}))
	suite.Require().Equal(200, rec.Code, rec.Body.String())
	change = suite.lastChange()
	suite.Equal(rules.ActionChanged, change.Kind)
	suite.True(change.ParamsChanged)

	// Clearing params is a change too.
	suite.lifecycle.reset()
	rec = suite.do("PUT", one, action(nil, map[string]any{"delay": "1h"}))
	suite.Require().Equal(200, rec.Code, rec.Body.String())
	suite.Equal(map[string]any{}, decodeData[ruleActionResponse](suite, rec).Params)
	suite.Equal([]rules.ChangeKind{rules.ActionParamsChanged}, suite.lifecycle.kinds())

	// A locked field on update: 422.
	rec = suite.do("PUT", one, action(map[string]any{"layout": "detailed"}, nil))
	suite.Require().Equal(422, rec.Code, rec.Body.String())
	suite.Contains(suite.errorsOf(rec)["params.layout"], "locked by the operator")

	// An action that registers no schema takes no params.
	suite.Require().NoError(suite.DB.Model(&effectors.EffectorAction{}).Where("agent_id = ? AND name = ?", suite.agent.ID, "notify-owner").
		Updates(map[string]any{"params_schema": nil, "params_defaults": nil, "params_locked": nil}).Error)
	rec = suite.do("PUT", one, action(map[string]any{"mention": true}, nil))
	suite.Require().Equal(422, rec.Code, rec.Body.String())
	suite.Contains(suite.errorsOf(rec)["params"], "declares no parameters")
	suite.Require().Equal(200, suite.do("PUT", one, action(nil, nil)).Code)
}

func (suite *RulesApiIntegrationSuite) TestPreview() {
	alice := suite.seedEvidence("UALICE", "not-satisfied")
	alice2 := suite.seedEvidence("UALICE", "not-satisfied")
	suite.seedEvidence("UBOB", "satisfied")
	noOwner := suite.seedEvidence("", "not-satisfied")
	lower := suite.seedEvidence("bob", "not-satisfied")

	body := suite.validRule()
	body["trigger"].(map[string]any)["when"] = `subject.status == "not-satisfied"`
	rec := suite.do("POST", "/api/rules/preview", body)
	suite.Require().Equal(200, rec.Code, rec.Body.String())
	p := decodeData[rulePreviewResponse](suite, rec)
	suite.Equal(5, p.Evaluated)
	suite.Equal(4, p.Matched)
	suite.Len(p.Subjects, 4)
	suite.Positive(p.WhenCost.Max)

	// Action 0: one target for Alice's two streams, bob's lowercase ID rejected, and the
	// stream without an owner fails its target expression.
	a0 := p.Actions[0]
	suite.Equal("platform-notify", a0.Effector.AgentName)
	suite.Equal("not-set", a0.EffectorStatus)
	suite.Require().Len(a0.Targets, 2)
	suite.Equal("slack-user:UALICE", a0.Targets[0].Identity)
	suite.True(a0.Targets[0].Allowed)
	suite.ElementsMatch([]string{alice.String(), alice2.String()}, a0.Targets[0].Subjects)
	effect := a0.Targets[0].Effect
	suite.Require().NotNil(effect)
	suite.Equal("activated", effect.Transition)
	suite.Equal("slack-user", effect.Target.Scheme)
	suite.Equal("UALICE", effect.Target.Value)
	suite.Equal("notify", effect.Action.Effect)
	suite.Len(effect.Trigger.Subjects, 2)
	suite.Len(effect.Trigger.Changes.Entered, 2)
	suite.Equal("slack-user:bob", a0.Targets[1].Identity)
	suite.False(a0.Targets[1].Allowed)
	suite.Contains(a0.Targets[1].Error, "must match")
	suite.Equal([]string{lower.String()}, a0.Targets[1].Subjects)
	suite.Equal(1, a0.NoTarget)
	suite.Require().Len(p.Errors, 1)
	suite.Equal(noOwner.String(), p.Errors[0].SubjectID)
	suite.Contains(p.Errors[0].Error, "no such key")
	suite.Require().NotNil(p.Errors[0].ActionIndex)

	// Action 1: a fixed target collects every matching subject.
	suite.Require().Len(p.Actions[1].Targets, 1)
	suite.Len(p.Actions[1].Targets[0].Subjects, 4)
	suite.NotEmpty(p.Warnings)

	bad := suite.validRule()
	bad["trigger"].(map[string]any)["when"] = "1"
	suite.Equal(422, suite.do("POST", "/api/rules/preview", bad).Code)
	var count int64
	suite.Require().NoError(suite.DB.Model(&effectors.Rule{}).Count(&count).Error)
	suite.Zero(count, "a preview saves nothing")
}

func (suite *RulesApiIntegrationSuite) TestEffectorActions() {
	rec := suite.do("GET", "/api/effector-actions", nil)
	suite.Require().Equal(200, rec.Code, rec.Body.String())
	var resp GenericDataListResponse[effectorActionResponse]
	suite.Require().NoError(json.Unmarshal(rec.Body.Bytes(), &resp))
	suite.Require().Len(resp.Data, 2)
	suite.Equal("block-repo", resp.Data[0].Name)
	suite.Equal("platform-notify", resp.Data[0].AgentName)
	suite.True(resp.Data[0].Fresh)

	rec = suite.do("GET", "/api/effector-actions?kind=state&target-scheme=slack-user", nil)
	suite.Require().NoError(json.Unmarshal(rec.Body.Bytes(), &resp))
	suite.Require().Len(resp.Data, 1)
	notify := resp.Data[0]
	suite.Equal("notify-owner", notify.Name)
	suite.Equal([]string{"slack-user:*", "slack-channel:#platform*"}, notify.Targets.Include)
	suite.Len(notify.TargetSchemes, 3)
	// slack-group is declared but no include pattern uses it.
	suite.Equal([]types.EffectorTargetScheme{{Name: "slack-user", ValuePattern: "U[A-Z0-9]+", Description: "Slack user ID"}, {Name: "slack-channel", ValuePattern: "#[a-z0-9-]+"}}, notify.AcceptedSchemes)
	suite.JSONEq(notifyOwnerSchema, string(notify.Params.Schema))
	suite.Equal(map[string]any{"layout": "short"}, notify.Params.Defaults)
	suite.Equal([]string{"layout"}, notify.Params.Locked)
	suite.Equal(map[string]any{"layout": "short", "mention": false}, notify.Params.EffectiveDefaults)

	rec = suite.do("GET", "/api/effector-actions?kind=event", nil)
	var events GenericDataListResponse[effectorActionResponse]
	suite.Require().NoError(json.Unmarshal(rec.Body.Bytes(), &events))
	suite.Require().Len(events.Data, 1)
	block := events.Data[0]
	suite.Equal("github-repo", block.AcceptedSchemes[0].Name)
	suite.Equal("null", string(block.Params.Schema), "an action without a schema takes no parameters")
	suite.Equal(map[string]any{}, block.Params.Defaults)
	suite.Equal([]string{}, block.Params.Locked)
	suite.Contains(rec.Body.String(), `"params":{"schema":null,"defaults":{},"locked":[],"effective-defaults":{}}`)

	rec = suite.do("GET", "/api/effector-actions?agent="+uuid.NewString(), nil)
	suite.Require().NoError(json.Unmarshal(rec.Body.Bytes(), &resp))
	suite.Empty(resp.Data)
}

func (suite *RulesApiIntegrationSuite) TestEffectRoutes() {
	rule := suite.createRule()
	now := time.Now().UTC().Truncate(time.Second)
	stream := suite.seedEvidence("UALICE", "not-satisfied")
	effect := effectors.Effect{
		RuleID: rule.ID, RuleActionID: rule.Actions[0].ID, AgentID: *suite.agent.ID, EffectorAction: "notify-owner",
		TargetIdentity: "slack-user:UALICE", State: effectors.EffectStateActive, Generation: 1,
		Transition: "activated", ActiveSince: &now,
	}
	suite.Require().NoError(suite.DB.Create(&effect).Error)
	suite.Require().NoError(suite.DB.Create(&effectors.RuleSubjectMatch{RuleID: rule.ID, SubjectID: stream, MatchedSince: now, Document: datatypes.JSON(`{"id":"x","title":"check UALICE","status":"not-satisfied"}`)}).Error)
	suite.Require().NoError(suite.DB.Create(&effectors.EffectSubject{EffectID: effect.ID, SubjectID: stream, MatchedSince: now, EnteredAt: &now}).Error)
	suite.Require().NoError(suite.DB.Create(&effectors.EffectHistory{
		EffectID: effect.ID, Generation: 1, Transition: "activated", State: "active",
		Entered: datatypes.NewJSONSlice([]string{stream.String()}), Left: datatypes.NewJSONSlice([]string{}), At: now,
	}).Error)

	rec := suite.do("GET", "/api/rules/"+rule.ID.String()+"/effects", nil)
	suite.Require().Equal(200, rec.Code, rec.Body.String())
	var list GenericDataListResponse[effectResponse]
	suite.Require().NoError(json.Unmarshal(rec.Body.Bytes(), &list))
	suite.Require().Len(list.Data, 1)
	suite.Equal("active", list.Data[0].State)
	suite.Require().Len(list.Data[0].Subjects, 1)
	suite.Equal(stream, list.Data[0].Subjects[0].ID)

	rec = suite.do("GET", "/api/rules/"+rule.ID.String()+"/effects?state=inactive", nil)
	suite.Require().NoError(json.Unmarshal(rec.Body.Bytes(), &list))
	suite.Empty(list.Data)

	rec = suite.do("GET", "/api/effects/"+effect.ID.String(), nil)
	suite.Require().Equal(200, rec.Code, rec.Body.String())
	got := decodeData[effectResponse](suite, rec)
	suite.Require().NotNil(got.Document)
	suite.Equal(types.EffectEventApply, got.Document.Type)
	suite.Equal("notify", got.Document.Effect.Action.Effect)
	suite.Equal("check UALICE", got.Document.Effect.Trigger.Subjects[0].Title)
	suite.Equal([]string{stream.String()}, got.Document.Effect.Trigger.Changes.Entered)

	rec = suite.do("GET", "/api/effects/"+effect.ID.String()+"/history", nil)
	suite.Require().Equal(200, rec.Code)
	var history GenericDataListResponse[effectHistoryResponse]
	suite.Require().NoError(json.Unmarshal(rec.Body.Bytes(), &history))
	suite.Require().Len(history.Data, 1)
	suite.Equal("activated", history.Data[0].Transition)

	rec = suite.do("GET", "/api/effects/"+effect.ID.String()+"/deliveries", nil)
	suite.Require().Equal(200, rec.Code)
	suite.Equal(404, suite.do("GET", "/api/effects/"+uuid.NewString(), nil).Code)
	suite.Equal(400, suite.do("GET", "/api/effects/nope", nil).Code)
}
