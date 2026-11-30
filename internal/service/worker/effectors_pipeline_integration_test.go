//go:build integration

package worker

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/compliance-framework/api/internal/config"
	"github.com/compliance-framework/api/internal/service/effects"
	"github.com/compliance-framework/api/internal/service/relational"
	"github.com/compliance-framework/api/internal/service/relational/effectors"
	evidencesvc "github.com/compliance-framework/api/internal/service/relational/evidence"
	"github.com/compliance-framework/api/internal/tests"
	"github.com/compliance-framework/api/sdk/types"
	oscalTypes_1_1_3 "github.com/defenseunicorns/go-oscal/src/types/oscal-1-1-3"
	"github.com/google/uuid"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/riverdriver/riverpgxv5"
	"github.com/stretchr/testify/suite"
	"go.uber.org/zap"
	"gorm.io/datatypes"
)

func TestEffectorsPipelineIntegration(t *testing.T) {
	suite.Run(t, new(EffectorsPipelineSuite))
}

type EffectorsPipelineSuite struct {
	tests.IntegrationTestSuite
}

func (s *EffectorsPipelineSuite) SetupTest() {
	s.Require().NoError(s.Migrator.Refresh())
}

// TestEvidenceToDelivery runs the real River jobs: evidence ingest writes the outbox, the
// dispatcher enqueues an evaluation, the effect activates and a delivery job is enqueued;
// passing evidence clears it.
func (s *EffectorsPipelineSuite) TestEvidenceToDelivery() {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	logger := zap.NewNop().Sugar()

	agent, err := s.CreateAgent("platform-notify")
	s.Require().NoError(err)
	now := time.Now()
	instance := uuid.New()
	s.Require().NoError(s.DB.Create(&effectors.AgentEffectorInstance{AgentID: *agent.ID, InstanceID: instance, RegisteredAt: now, HeartbeatAt: &now}).Error)
	s.Require().NoError(s.DB.Create(&effectors.EffectorAction{
		AgentID: *agent.ID, InstanceID: instance, Name: "notify-owner", Plugin: "slack", Effect: "notify",
		RuleKinds:     datatypes.NewJSONSlice([]string{"state"}),
		Targets:       datatypes.NewJSONType(types.EffectorActionTargets{Include: []string{"slack-user:*"}}),
		TargetSchemes: datatypes.NewJSONSlice([]types.EffectorTargetScheme{{Name: "slack-user", ValuePattern: "U[A-Z0-9]+"}}),
	}).Error)
	target := `"slack-user:" + subject.labels["owner"]`
	rule := effectors.Rule{
		Name: "notify owners", Source: effectors.SourceEvidence, Kind: effectors.RuleKindState,
		WhenExpr: `subject.status == "not-satisfied"`, Enabled: true,
		Actions: []effectors.RuleAction{{AgentID: *agent.ID, EffectorAction: "notify-owner", TargetExpr: &target}},
	}
	s.Require().NoError(s.DB.Create(&rule).Error)

	cfg := &config.Config{Effector: &config.EffectorConfig{SigningKeyPath: "/unused"}}
	scheduler := &riverEffectScheduler{}
	engine, err := newEffectsEngine(s.DB, cfg, scheduler, logger)
	s.Require().NoError(err)

	workers := river.NewWorkers()
	pool, _ := newTestRiver(s.T(), s.DB, river.NewWorkers())
	periodic := registerEffectorWorkers(workers, s.DB, pool, engine, newTestDeliverer(s.T(), s.DB, ""), logger)
	riverCfg := river.Config{
		Queues:            map[string]river.QueueConfig{river.QueueDefault: {MaxWorkers: 1}, "scheduler": {MaxWorkers: 1}},
		Workers:           workers,
		PeriodicJobs:      periodic,
		FetchPollInterval: 50 * time.Millisecond,
		FetchCooldown:     20 * time.Millisecond,
	}
	addEffectorQueues(&riverCfg)
	client, err := river.NewClient(riverpgxv5.New(pool), &riverCfg)
	s.Require().NoError(err)
	scheduler.client = client
	s.Require().NoError(client.Start(ctx))
	defer func() { _ = client.Stop(context.Background()) }()

	evidence := evidencesvc.NewEvidenceService(s.DB, logger, &config.Config{}, nil, evidencesvc.WithDomainEvents())
	stream := uuid.New()
	ingest := func(status string) {
		ts := time.Now().UTC()
		_, err := evidence.Create(ctx, evidencesvc.CreateEvidenceParams{
			Evidence: relational.Evidence{
				UUID: stream, Title: "branch protection", Start: ts.Add(-time.Second), End: ts,
				Status: datatypes.NewJSONType(oscalTypes_1_1_3.ObjectiveStatus{State: status}),
			},
			Labels: []relational.Labels{{Name: "owner", Value: "UALICE"}},
		})
		s.Require().NoError(err)
	}

	ingest("not-satisfied")
	effect := s.waitForEffect(ctx, "slack-user:UALICE", effectors.EffectStateActive)
	s.Equal(int64(1), effect.Generation)
	s.waitForDeliverJob(ctx, effect.ID, 1)

	ingest("satisfied")
	effect = s.waitForEffect(ctx, "slack-user:UALICE", effectors.EffectStateInactive)
	s.Equal(effects.TransitionCleared, effect.Transition)
	s.Equal(int64(2), effect.Generation)
	s.waitForDeliverJob(ctx, effect.ID, 2)
}

func (s *EffectorsPipelineSuite) waitForEffect(ctx context.Context, target, state string) effectors.Effect {
	for {
		var e effectors.Effect
		err := s.DB.Where("target_identity = ? AND state = ?", target, state).First(&e).Error
		if err == nil {
			return e
		}
		select {
		case <-ctx.Done():
			s.FailNow("timed out waiting for the effect", "%s %s", target, state)
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func (s *EffectorsPipelineSuite) waitForDeliverJob(ctx context.Context, effectID uuid.UUID, generation int64) {
	for {
		var rows []struct{ Args []byte }
		s.Require().NoError(s.DB.Raw(`SELECT args FROM river_job WHERE kind = ?`, effects.JobKindDeliver).Scan(&rows).Error)
		for _, row := range rows {
			var args map[string]any
			s.Require().NoError(json.Unmarshal(row.Args, &args))
			if args["effect_id"] == effectID.String() && args["generation"] == float64(generation) {
				s.Len(args, 2, "deliver args are exactly {effect_id, generation}")
				return
			}
		}
		select {
		case <-ctx.Done():
			s.FailNow("timed out waiting for the delivery job")
		case <-time.After(100 * time.Millisecond):
		}
	}
}
