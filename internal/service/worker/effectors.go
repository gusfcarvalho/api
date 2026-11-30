package worker

import (
	"context"
	"fmt"
	"time"

	"github.com/compliance-framework/api/internal/config"
	"github.com/compliance-framework/api/internal/service/outbox"
	"github.com/compliance-framework/api/internal/service/rules"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/rivertype"
	"github.com/robfig/cron/v3"
	"go.uber.org/zap"
	"gorm.io/gorm"
)

// Queues of the effector rule engine.
const (
	RulesQueue   = "rules"
	EffectsQueue = "effects"
)

// Job kinds of the outbox.
const (
	JobKindDomainEventsDispatch = "domain-events.dispatch"
	JobKindDomainEventsPrune    = "domain-events.prune"
)

// domainEventsDispatchInterval is how often the outbox is dispatched.
const domainEventsDispatchInterval = 2 * time.Second

// maxDispatchBatches bounds how many full batches one dispatch run claims.
const maxDispatchBatches = 20

// DomainEventsDispatchArgs are the (empty) args of the periodic dispatch job.
type DomainEventsDispatchArgs struct{}

// Kind implements river.JobArgs.
func (DomainEventsDispatchArgs) Kind() string { return JobKindDomainEventsDispatch }

// DomainEventsPruneArgs are the (empty) args of the daily outbox prune job.
type DomainEventsPruneArgs struct{}

// Kind implements river.JobArgs.
func (DomainEventsPruneArgs) Kind() string { return JobKindDomainEventsPrune }

// evaluateSubjectInsertOpts are the insert options of a rules.evaluate-subject job.
func evaluateSubjectInsertOpts() *river.InsertOpts {
	return &river.InsertOpts{Queue: RulesQueue, MaxAttempts: 5}
}

// txInserter inserts jobs inside a pgx transaction (river.Client.InsertManyTx).
type txInserter interface {
	InsertManyTx(ctx context.Context, tx pgx.Tx, params []river.InsertManyParams) ([]*rivertype.JobInsertResult, error)
}

// DomainEventsDispatchWorker turns outbox rows into rules.evaluate-subject jobs.
type DomainEventsDispatchWorker struct {
	river.WorkerDefaults[DomainEventsDispatchArgs]
	pool   *pgxpool.Pool
	logger *zap.SugaredLogger
	// inserter overrides the River client from the job context (tests).
	inserter txInserter
}

// NewDomainEventsDispatchWorker builds the worker over the River pgx pool.
func NewDomainEventsDispatchWorker(pool *pgxpool.Pool, logger *zap.SugaredLogger) *DomainEventsDispatchWorker {
	if logger == nil {
		logger = zap.NewNop().Sugar()
	}
	return &DomainEventsDispatchWorker{pool: pool, logger: logger}
}

// Timeout bounds one dispatch run.
func (w *DomainEventsDispatchWorker) Timeout(*river.Job[DomainEventsDispatchArgs]) time.Duration {
	return time.Minute
}

// Work claims batches until one isn't full, each in its own transaction with the jobs it
// enqueues.
func (w *DomainEventsDispatchWorker) Work(ctx context.Context, _ *river.Job[DomainEventsDispatchArgs]) error {
	client := w.inserter
	if client == nil {
		fromCtx, err := river.ClientFromContextSafely[pgx.Tx](ctx)
		if err != nil {
			return fmt.Errorf("domain events dispatch: %w", err)
		}
		client = fromCtx
	}
	enqueue := func(ctx context.Context, tx pgx.Tx, subjects []outbox.Subject) error {
		params := make([]river.InsertManyParams, 0, len(subjects))
		for _, s := range subjects {
			params = append(params, river.InsertManyParams{
				Args:       rules.EvaluateSubjectArgs{Source: s.Source, SubjectID: s.SubjectID},
				InsertOpts: evaluateSubjectInsertOpts(),
			})
		}
		_, err := client.InsertManyTx(ctx, tx, params)
		return err
	}
	for range maxDispatchBatches {
		n, err := w.dispatchOnce(ctx, enqueue)
		if err != nil {
			return err
		}
		if n < outbox.DefaultBatchSize {
			return nil
		}
	}
	return nil
}

func (w *DomainEventsDispatchWorker) dispatchOnce(ctx context.Context, enqueue outbox.EnqueueFunc) (int, error) {
	tx, err := w.pool.Begin(ctx)
	if err != nil {
		return 0, fmt.Errorf("domain events dispatch: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	n, err := outbox.Dispatch(ctx, tx, outbox.DefaultBatchSize, time.Now(), enqueue)
	if err != nil {
		return 0, fmt.Errorf("domain events dispatch: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, fmt.Errorf("domain events dispatch: commit: %w", err)
	}
	return n, nil
}

// DomainEventsPruneWorker deletes processed outbox rows older than outbox.Retention.
type DomainEventsPruneWorker struct {
	river.WorkerDefaults[DomainEventsPruneArgs]
	db     *gorm.DB
	logger *zap.SugaredLogger
	now    func() time.Time
}

// NewDomainEventsPruneWorker builds the worker.
func NewDomainEventsPruneWorker(db *gorm.DB, logger *zap.SugaredLogger) *DomainEventsPruneWorker {
	if logger == nil {
		logger = zap.NewNop().Sugar()
	}
	return &DomainEventsPruneWorker{db: db, logger: logger, now: time.Now}
}

// Work implements river.Worker.
func (w *DomainEventsPruneWorker) Work(ctx context.Context, _ *river.Job[DomainEventsPruneArgs]) error {
	deleted, err := outbox.Prune(ctx, w.db, w.now().Add(-outbox.Retention))
	if err != nil {
		return err
	}
	if deleted > 0 {
		w.logger.Infow("Pruned domain events", "deleted", deleted)
	}
	return nil
}

// domainEventsPeriodicJobs dispatches the outbox every 2s and prunes it daily.
func domainEventsPeriodicJobs() []*river.PeriodicJob {
	daily, _ := cron.ParseStandard("@daily")
	return []*river.PeriodicJob{
		river.NewPeriodicJob(
			river.PeriodicInterval(domainEventsDispatchInterval),
			func() (river.JobArgs, *river.InsertOpts) {
				return DomainEventsDispatchArgs{}, &river.InsertOpts{Queue: RulesQueue, MaxAttempts: 1}
			},
			&river.PeriodicJobOpts{RunOnStart: true},
		),
		river.NewPeriodicJob(
			daily,
			func() (river.JobArgs, *river.InsertOpts) {
				return DomainEventsPruneArgs{}, &river.InsertOpts{
					Queue: "scheduler", MaxAttempts: 3,
					UniqueOpts: river.UniqueOpts{ByArgs: true, ByPeriod: time.Hour},
				}
			},
			&river.PeriodicJobOpts{RunOnStart: false},
		),
	}
}

// RulesEvaluateSubjectWorker evaluates a source's enabled rules against one subject.
type RulesEvaluateSubjectWorker struct {
	river.WorkerDefaults[rules.EvaluateSubjectArgs]
	logger *zap.SugaredLogger
}

// Work implements river.Worker. Rule evaluation comes with the effect state machine.
func (w *RulesEvaluateSubjectWorker) Work(_ context.Context, job *river.Job[rules.EvaluateSubjectArgs]) error {
	w.logger.Debugw("Rule evaluation is not implemented yet", "source", job.Args.Source, "subject_id", job.Args.SubjectID)
	return nil
}

// effectorsEnabled reports whether the rule engine runs: effectors are on (a signing key).
func effectorsEnabled(cfg *config.Config) bool {
	return cfg != nil && cfg.Effector.Enabled()
}

// registerEffectorWorkers adds the rule engine's workers and returns its periodic jobs.
func registerEffectorWorkers(workers *river.Workers, db *gorm.DB, pool *pgxpool.Pool, logger *zap.SugaredLogger) []*river.PeriodicJob {
	river.AddWorker(workers, NewDomainEventsDispatchWorker(pool, logger))
	river.AddWorker(workers, NewDomainEventsPruneWorker(db, logger))
	river.AddWorker(workers, &RulesEvaluateSubjectWorker{logger: logger})
	return domainEventsPeriodicJobs()
}

// addEffectorQueues adds the rule engine's queues.
func addEffectorQueues(riverConfig *river.Config) {
	riverConfig.Queues[RulesQueue] = river.QueueConfig{MaxWorkers: 5}
	riverConfig.Queues[EffectsQueue] = river.QueueConfig{MaxWorkers: 10}
}
