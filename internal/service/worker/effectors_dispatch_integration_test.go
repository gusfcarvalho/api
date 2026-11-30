//go:build integration

package worker

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/compliance-framework/api/internal/service/effects"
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
	river.AddWorker(workers, &RulesBackfillWorker{})
	river.AddWorker(workers, &EffectsTickWorker{})
	river.AddWorker(workers, &EffectsDeliverWorker{})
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

func (s *DomainEventsDispatchSuite) jobs() []struct {
	Kind        string
	Queue       string
	Args        []byte
	ScheduledAt time.Time
} {
	var rows []struct {
		Kind        string
		Queue       string
		Args        []byte
		ScheduledAt time.Time
	}
	s.Require().NoError(s.DB.Raw(`SELECT kind, queue, args, scheduled_at FROM river_job ORDER BY id`).Scan(&rows).Error)
	return rows
}

func (s *DomainEventsDispatchSuite) unprocessed() int64 {
	var n int64
	s.Require().NoError(s.DB.Model(&effectors.DomainEvent{}).Where("processed_at IS NULL").Count(&n).Error)
	return n
}

// Engine job rows left in the outbox (the enqueue after commit failed) become their jobs.
func (s *DomainEventsDispatchSuite) TestDispatchEnqueuesEngineJobs() {
	w := s.newWorker()
	effectID, ruleID, actionID := uuid.New(), uuid.New(), uuid.New()
	at := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	_, err := outbox.WriteJob(s.DB, effectors.DomainEventEffectTick, effectID, effects.TickPayload{At: at}, time.Now())
	s.Require().NoError(err)
	_, err = outbox.WriteJob(s.DB, effectors.DomainEventEffectDeliver, effectID, effects.DeliverPayload{Generation: 3}, time.Now())
	s.Require().NoError(err)
	_, err = outbox.WriteJob(s.DB, effectors.DomainEventRuleBackfill, ruleID, effects.BackfillPayload{RuleActionID: &actionID}, time.Now())
	s.Require().NoError(err)

	s.Require().NoError(w.Work(context.Background(), &river.Job[DomainEventsDispatchArgs]{}))

	jobs := s.jobs()
	s.Require().Len(jobs, 3)
	var tick effects.TickArgs
	s.Equal(effects.JobKindTick, jobs[0].Kind)
	s.Require().NoError(json.Unmarshal(jobs[0].Args, &tick))
	s.Equal(effectID, tick.EffectID)
	s.True(jobs[0].ScheduledAt.Equal(at), "the tick is scheduled at its time")
	var deliver effects.DeliverArgs
	s.Equal(effects.JobKindDeliver, jobs[1].Kind)
	s.Require().NoError(json.Unmarshal(jobs[1].Args, &deliver))
	s.Equal(effects.DeliverArgs{EffectID: effectID, Generation: 3}, deliver)
	var backfill rules.BackfillArgs
	s.Equal(rules.JobKindBackfill, jobs[2].Kind)
	s.Equal(RulesQueue, jobs[2].Queue)
	s.Require().NoError(json.Unmarshal(jobs[2].Args, &backfill))
	s.Equal(ruleID, backfill.RuleID)
	s.Equal(actionID, *backfill.RuleActionID)
	s.Zero(s.unprocessed())
}

// A change to a subject whose evaluation is running stays in the outbox until it can be
// enqueued (the running evaluation may have read the subject before it); one that's queued
// is folded into the queued job.
func (s *DomainEventsDispatchSuite) TestDispatchKeepsChangesOfARunningEvaluation() {
	w := s.newWorker()
	s.Require().NoError(s.DB.Create(&effectors.Rule{Name: "r", Source: effectors.SourceEvidence, Kind: effectors.RuleKindState, WhenExpr: "true", Enabled: true}).Error)
	a := uuid.New()
	s.Require().NoError(outbox.SubjectChanged(s.DB, effectors.SourceEvidence, a))
	s.Require().NoError(w.Work(context.Background(), &river.Job[DomainEventsDispatchArgs]{}))
	s.Require().Len(s.evaluateJobs(), 1)

	// Queued: a second change is folded into it.
	s.Require().NoError(outbox.SubjectChanged(s.DB, effectors.SourceEvidence, a))
	s.Require().NoError(w.Work(context.Background(), &river.Job[DomainEventsDispatchArgs]{}))
	s.Len(s.evaluateJobs(), 1)
	s.Zero(s.unprocessed())

	// Running: the change waits.
	s.Require().NoError(s.DB.Exec(`UPDATE river_job SET state = 'running', attempt = 1, attempted_at = now()`).Error)
	s.Require().NoError(outbox.SubjectChanged(s.DB, effectors.SourceEvidence, a))
	s.Require().NoError(outbox.SubjectChanged(s.DB, effectors.SourceEvidence, a))
	s.Require().NoError(w.Work(context.Background(), &river.Job[DomainEventsDispatchArgs]{}))
	s.Len(s.evaluateJobs(), 1)
	s.Equal(int64(1), s.unprocessed(), "only the newest row of the subject is kept")

	// Done: the next dispatch enqueues it.
	s.Require().NoError(s.DB.Exec(`UPDATE river_job SET state = 'completed', finalized_at = now()`).Error)
	s.Require().NoError(w.Work(context.Background(), &river.Job[DomainEventsDispatchArgs]{}))
	s.Len(s.evaluateJobs(), 2)
	s.Zero(s.unprocessed())
}

func (s *DomainEventsDispatchSuite) TestActiveBackfillRules() {
	workers := river.NewWorkers()
	river.AddWorker(workers, &RulesBackfillWorker{})
	_, client := newTestRiver(s.T(), s.DB, workers)
	s.Require().NoError(s.DB.Exec(`DELETE FROM river_job`).Error)
	running, done := uuid.New(), uuid.New()
	_, err := client.Insert(context.Background(), rules.BackfillArgs{RuleID: running}, &river.InsertOpts{Queue: RulesQueue})
	s.Require().NoError(err)
	res, err := client.Insert(context.Background(), rules.BackfillArgs{RuleID: done}, &river.InsertOpts{Queue: RulesQueue})
	s.Require().NoError(err)
	s.Require().NoError(s.DB.Exec(`UPDATE river_job SET state = 'completed', finalized_at = now() WHERE id = ?`, res.Job.ID).Error)

	active, err := activeBackfillRules(context.Background(), s.DB)
	s.Require().NoError(err)
	s.Equal(map[uuid.UUID]struct{}{running: {}}, active)
}
