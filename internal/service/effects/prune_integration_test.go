//go:build integration

package effects

import (
	"context"
	"testing"
	"time"

	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"github.com/compliance-framework/api/internal/tests"
	"github.com/google/uuid"
	"github.com/stretchr/testify/suite"
	"gorm.io/datatypes"
)

func TestPruneIntegration(t *testing.T) {
	suite.Run(t, new(PruneSuite))
}

type PruneSuite struct {
	tests.IntegrationTestSuite
}

func (s *PruneSuite) SetupTest() {
	s.Require().NoError(s.Migrator.Refresh())
}

func (s *PruneSuite) TestRetention() {
	agent, err := s.CreateAgent("a")
	s.Require().NoError(err)
	now := time.Now().UTC()
	old := now.Add(-25 * time.Hour)
	target := "slack-user:UA"
	mk := func(name string) effectors.Rule {
		r := effectors.Rule{Name: name, Source: effectors.SourceEvidence, Kind: effectors.RuleKindState, WhenExpr: "true", Enabled: true,
			Actions: []effectors.RuleAction{{AgentID: *agent.ID, EffectorAction: "n", TargetIdentity: &target}, {AgentID: *agent.ID, EffectorAction: "m", TargetIdentity: &target}}}
		s.Require().NoError(s.DB.Create(&r).Error)
		return r
	}
	live, deletedOld, deletedNew := mk("live"), mk("deleted-old"), mk("deleted-new")
	effect := func(r effectors.Rule, a int) effectors.Effect {
		e := effectors.Effect{RuleID: r.ID, RuleActionID: r.Actions[a].ID, AgentID: *agent.ID, EffectorAction: r.Actions[a].EffectorAction, TargetIdentity: target, State: effectors.EffectStateInactive}
		s.Require().NoError(s.DB.Create(&e).Error)
		return e
	}
	liveEffect := effect(live, 0)
	removedActionEffect := effect(live, 1)
	effect(deletedOld, 0)
	keptEffect := effect(deletedNew, 0)

	s.Require().NoError(s.DB.Model(&effectors.Rule{}).Where("id = ?", deletedOld.ID).Update("deleted_at", old).Error)
	s.Require().NoError(s.DB.Model(&effectors.Rule{}).Where("id = ?", deletedNew.ID).Update("deleted_at", now).Error)
	s.Require().NoError(s.DB.Model(&effectors.RuleAction{}).Where("id = ?", live.Actions[1].ID).Update("deleted_at", old).Error)

	s.Require().NoError(s.DB.Create(&[]effectors.EffectHistory{
		{EffectID: liveEffect.ID, Generation: 1, Transition: "activated", State: "active", Entered: datatypes.NewJSONSlice([]string{}), Left: datatypes.NewJSONSlice([]string{}), At: old},
		{EffectID: liveEffect.ID, Generation: 2, Transition: "cleared", State: "inactive", Entered: datatypes.NewJSONSlice([]string{}), Left: datatypes.NewJSONSlice([]string{}), At: now},
	}).Error)
	s.Require().NoError(s.DB.Create(&[]effectors.EffectDelivery{
		{EffectID: liveEffect.ID, Generation: 1, WebhookID: "a", Attempt: 1, At: old},
		{EffectID: liveEffect.ID, Generation: 2, WebhookID: "b", Attempt: 1, At: now},
	}).Error)
	processedOld, processedNew := old, now
	s.Require().NoError(s.DB.Create(&[]effectors.DomainEvent{
		{Source: "evidence", Kind: "subject-changed", SubjectID: uuid.New(), OccurredAt: old, ProcessedAt: &processedOld},
		{Source: "evidence", Kind: "subject-changed", SubjectID: uuid.New(), OccurredAt: now, ProcessedAt: &processedNew},
		{Source: "evidence", Kind: "subject-changed", SubjectID: uuid.New(), OccurredAt: old},
	}).Error)

	res, err := Prune(context.Background(), s.DB, now.Add(-Retention))
	s.Require().NoError(err)
	s.Equal(PruneResult{History: 1, Deliveries: 1, DomainEvents: 1, Rules: 1, RuleActions: 3}, res)

	count := func(model any, where string, args ...any) int64 {
		var n int64
		s.Require().NoError(s.DB.Unscoped().Model(model).Where(where, args...).Count(&n).Error)
		return n
	}
	s.Equal(int64(1), count(&effectors.EffectHistory{}, "true"))
	s.Equal(int64(1), count(&effectors.EffectDelivery{}, "true"))
	s.Equal(int64(2), count(&effectors.DomainEvent{}, "true"))
	s.Equal(int64(2), count(&effectors.Rule{}, "true"), "live and recently deleted rules stay")
	s.Equal(int64(1), count(&effectors.Effect{}, "id = ?", liveEffect.ID))
	s.Equal(int64(0), count(&effectors.Effect{}, "id = ?", removedActionEffect.ID))
	s.Equal(int64(1), count(&effectors.Effect{}, "id = ?", keptEffect.ID))
	s.Equal(int64(3), count(&effectors.RuleAction{}, "true"))
}
