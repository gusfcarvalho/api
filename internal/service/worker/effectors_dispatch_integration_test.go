//go:build integration

package worker

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/compliance-framework/api/internal/service/outbox"
	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"github.com/compliance-framework/api/internal/service/rules"
	"github.com/compliance-framework/api/internal/tests"
	"github.com/google/uuid"
	"github.com/riverqueue/river"
	"github.com/stretchr/testify/suite"
)

func TestDomainEventsDispatchIntegration(t *testing.T) {
	suite.Run(t, new(DomainEventsDispatchSuite))
}

type DomainEventsDispatchSuite struct {
	tests.IntegrationTestSuite
}

func (s *DomainEventsDispatchSuite) SetupTest() {
	s.Require().NoError(s.Migrator.Refresh())
}

func (s *DomainEventsDispatchSuite) newWorker() *DomainEventsDispatchWorker {
	workers := river.NewWorkers()
	river.AddWorker(workers, &RulesEvaluateSubjectWorker{})
	pool, client := newTestRiver(s.T(), s.DB, workers)
	s.Require().NoError(s.DB.Exec(`DELETE FROM river_job`).Error)
	w := NewDomainEventsDispatchWorker(pool, nil)
	w.inserter = client
	return w
}

func (s *DomainEventsDispatchSuite) evaluateJobs() []rules.EvaluateSubjectArgs {
	var rows []struct {
		Kind  string
		Queue string
		Args  []byte
	}
	s.Require().NoError(s.DB.Raw(`SELECT kind, queue, args FROM river_job ORDER BY id`).Scan(&rows).Error)
	var out []rules.EvaluateSubjectArgs
	for _, row := range rows {
		s.Equal(rules.JobKindEvaluateSubject, row.Kind)
		s.Equal(RulesQueue, row.Queue)
		var args rules.EvaluateSubjectArgs
		s.Require().NoError(json.Unmarshal(row.Args, &args))
		out = append(out, args)
	}
	return out
}

func (s *DomainEventsDispatchSuite) TestDispatchFoldsSubjectsAndMarksProcessed() {
	w := s.newWorker()
	s.Require().NoError(s.DB.Create(&effectors.Rule{Name: "r", Source: effectors.SourceEvidence, Kind: effectors.RuleKindState, WhenExpr: "true", Enabled: true}).Error)

	a, b := uuid.New(), uuid.New()
	for _, id := range []uuid.UUID{a, b, a, a} {
		s.Require().NoError(outbox.SubjectChanged(s.DB, effectors.SourceEvidence, id))
	}

	s.Require().NoError(w.Work(context.Background(), &river.Job[DomainEventsDispatchArgs]{}))

	jobs := s.evaluateJobs()
	s.Require().Len(jobs, 2)
	s.ElementsMatch([]uuid.UUID{a, b}, []uuid.UUID{jobs[0].SubjectID, jobs[1].SubjectID})
	s.Equal(effectors.SourceEvidence, jobs[0].Source)

	var unprocessed int64
	s.Require().NoError(s.DB.Model(&effectors.DomainEvent{}).Where("processed_at IS NULL").Count(&unprocessed).Error)
	s.Zero(unprocessed)

	// A second run finds nothing to do.
	s.Require().NoError(w.Work(context.Background(), &river.Job[DomainEventsDispatchArgs]{}))
	s.Len(s.evaluateJobs(), 2)
}

func (s *DomainEventsDispatchSuite) TestDispatchWithoutEnabledRulesOnlyMarksProcessed() {
	w := s.newWorker()
	s.Require().NoError(s.DB.Create(&effectors.Rule{Name: "off", Source: effectors.SourceEvidence, Kind: effectors.RuleKindState, WhenExpr: "true", Enabled: false}).Error)
	s.Require().NoError(outbox.SubjectChanged(s.DB, effectors.SourceEvidence, uuid.New()))

	s.Require().NoError(w.Work(context.Background(), &river.Job[DomainEventsDispatchArgs]{}))

	s.Empty(s.evaluateJobs())
	var unprocessed int64
	s.Require().NoError(s.DB.Model(&effectors.DomainEvent{}).Where("processed_at IS NULL").Count(&unprocessed).Error)
	s.Zero(unprocessed)
}

func (s *DomainEventsDispatchSuite) TestPruneDeletesOldProcessedRows() {
	now := time.Now()
	old := now.Add(-25 * time.Hour)
	recent := now.Add(-time.Hour)
	rows := []effectors.DomainEvent{
		{Source: effectors.SourceEvidence, Kind: effectors.DomainEventSubjectChanged, SubjectID: uuid.New(), OccurredAt: old, ProcessedAt: &old},
		{Source: effectors.SourceEvidence, Kind: effectors.DomainEventSubjectChanged, SubjectID: uuid.New(), OccurredAt: recent, ProcessedAt: &recent},
		{Source: effectors.SourceEvidence, Kind: effectors.DomainEventSubjectChanged, SubjectID: uuid.New(), OccurredAt: old},
	}
	s.Require().NoError(s.DB.Create(&rows).Error)

	w := NewDomainEventsPruneWorker(s.DB, nil)
	s.Require().NoError(w.Work(context.Background(), &river.Job[DomainEventsPruneArgs]{}))

	var left []effectors.DomainEvent
	s.Require().NoError(s.DB.Order("id").Find(&left).Error)
	s.Require().Len(left, 2)
	s.Equal(rows[1].ID, left[0].ID)
	s.Nil(left[1].ProcessedAt, "unprocessed rows are never pruned")
}
