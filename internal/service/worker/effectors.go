package worker

import (
	"context"
	"fmt"
	"math/rand/v2"
	"time"

	"github.com/compliance-framework/api/internal/config"
	"github.com/compliance-framework/api/internal/service/effector"
	"github.com/compliance-framework/api/internal/service/effects"
	"github.com/compliance-framework/api/internal/service/outbox"
	"github.com/compliance-framework/api/internal/service/rules"
	"github.com/google/uuid"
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

// Job kinds of retention and the now sweep.
const (
	JobKindEffectsPrune = "effects.prune"
	JobKindRulesSweep   = "rules.sweep"
)

// rulesSweepInterval is how often rules whose `when` references now are re-evaluated.
const rulesSweepInterval = time.Minute

// EffectsPruneArgs are the (empty) args of the hourly retention job.
type EffectsPruneArgs struct{}

// Kind implements river.JobArgs.
func (EffectsPruneArgs) Kind() string { return JobKindEffectsPrune }

// EffectsPruneWorker deletes what's past effects.Retention: effect history and deliveries,
// processed outbox rows, and soft-deleted rules and rule actions with their effects.
type EffectsPruneWorker struct {
	river.WorkerDefaults[EffectsPruneArgs]
	db     *gorm.DB
	logger *zap.SugaredLogger
	now    func() time.Time
}

// NewEffectsPruneWorker builds the worker.
func NewEffectsPruneWorker(db *gorm.DB, logger *zap.SugaredLogger) *EffectsPruneWorker {
	if logger == nil {
		logger = zap.NewNop().Sugar()
	}
	return &EffectsPruneWorker{db: db, logger: logger, now: time.Now}
}

// Work implements river.Worker.
func (w *EffectsPruneWorker) Work(ctx context.Context, _ *river.Job[EffectsPruneArgs]) error {
	res, err := effects.Prune(ctx, w.db, w.now().Add(-effects.Retention))
	if err != nil {
		return err
	}
	if res != (effects.PruneResult{}) {
		w.logger.Infow("Pruned effector data", "history", res.History, "deliveries", res.Deliveries,
			"domain_events", res.DomainEvents, "rules", res.Rules, "rule_actions", res.RuleActions)
	}
	return nil
}

// RulesSweepArgs are the (empty) args of the periodic now sweep.
type RulesSweepArgs struct{}

// Kind implements river.JobArgs.
func (RulesSweepArgs) Kind() string { return JobKindRulesSweep }

// RulesSweepWorker re-evaluates rules whose `when` references now (their result can change
// without a write) by enqueuing a backfill of each, at most one per rule per interval.
type RulesSweepWorker struct {
	river.WorkerDefaults[RulesSweepArgs]
	engine *effects.Engine
}

// Work implements river.Worker.
func (w *RulesSweepWorker) Work(ctx context.Context, _ *river.Job[RulesSweepArgs]) error {
	ids, err := w.engine.NowDependentRules(ctx)
	if err != nil || len(ids) == 0 {
		return err
	}
	client, err := river.ClientFromContextSafely[pgx.Tx](ctx)
	if err != nil {
		return fmt.Errorf("rules sweep: %w", err)
	}
	params := make([]river.InsertManyParams, 0, len(ids))
	for _, id := range ids {
		params = append(params, river.InsertManyParams{
			Args: rules.BackfillArgs{RuleID: id},
			InsertOpts: &river.InsertOpts{Queue: RulesQueue, MaxAttempts: 5,
				UniqueOpts: river.UniqueOpts{ByArgs: true, ByPeriod: rulesSweepInterval}},
		})
	}
	_, err = client.InsertMany(ctx, params)
	return err
}

// domainEventsPeriodicJobs dispatches the outbox every 2s, prunes effector data hourly and
// sweeps now-dependent rules every minute. (domain-events.prune is still registered for
// jobs already queued; effects.prune prunes the outbox now.)
func domainEventsPeriodicJobs() []*river.PeriodicJob {
	hourly, _ := cron.ParseStandard("@hourly")
	return []*river.PeriodicJob{
		river.NewPeriodicJob(
			river.PeriodicInterval(domainEventsDispatchInterval),
			func() (river.JobArgs, *river.InsertOpts) {
				return DomainEventsDispatchArgs{}, &river.InsertOpts{Queue: RulesQueue, MaxAttempts: 1}
			},
			&river.PeriodicJobOpts{RunOnStart: true},
		),
		river.NewPeriodicJob(
			hourly,
			func() (river.JobArgs, *river.InsertOpts) {
				return EffectsPruneArgs{}, &river.InsertOpts{
					Queue: "scheduler", MaxAttempts: 3,
					UniqueOpts: river.UniqueOpts{ByArgs: true, ByPeriod: 30 * time.Minute},
				}
			},
			&river.PeriodicJobOpts{RunOnStart: true},
		),
		river.NewPeriodicJob(
			river.PeriodicInterval(rulesSweepInterval),
			func() (river.JobArgs, *river.InsertOpts) {
				return RulesSweepArgs{}, &river.InsertOpts{Queue: RulesQueue, MaxAttempts: 1}
			},
			&river.PeriodicJobOpts{RunOnStart: false},
		),
	}
}

// RulesEvaluateSubjectWorker evaluates a source's enabled rules against one subject.
type RulesEvaluateSubjectWorker struct {
	river.WorkerDefaults[rules.EvaluateSubjectArgs]
	engine *effects.Engine
}

// Work implements river.Worker.
func (w *RulesEvaluateSubjectWorker) Work(ctx context.Context, job *river.Job[rules.EvaluateSubjectArgs]) error {
	return w.engine.EvaluateSubject(ctx, job.Args.Source, job.Args.SubjectID)
}

// RulesBackfillWorker evaluates a rule, or one of its actions, against every subject.
type RulesBackfillWorker struct {
	river.WorkerDefaults[rules.BackfillArgs]
	engine *effects.Engine
}

// Timeout bounds one backfill.
func (w *RulesBackfillWorker) Timeout(*river.Job[rules.BackfillArgs]) time.Duration {
	return 30 * time.Minute
}

// Work implements river.Worker.
func (w *RulesBackfillWorker) Work(ctx context.Context, job *river.Job[rules.BackfillArgs]) error {
	return w.engine.Backfill(ctx, job.Args.RuleID, job.Args.RuleActionID)
}

// EffectsTickWorker re-runs the state machine for one effect at its scheduled time.
type EffectsTickWorker struct {
	river.WorkerDefaults[effects.TickArgs]
	engine *effects.Engine
}

// Work implements river.Worker.
func (w *EffectsTickWorker) Work(ctx context.Context, job *river.Job[effects.TickArgs]) error {
	return w.engine.Tick(ctx, job.Args.EffectID)
}

// EffectsDeliverWorker delivers one generation of an effect to its agent
// (wire-interface.md "Responses and retries"): skipped once superseded, snoozed while the
// agent's effector isn't ready, retried with capped exponential backoff on 429, 5xx and
// timeouts, and given up after 24h (applied status unknown).
type EffectsDeliverWorker struct {
	river.WorkerDefaults[effects.DeliverArgs]
	deliverer *effector.Deliverer
}

// Timeout bounds one attempt; the HTTP client has its own (shorter) delivery timeout.
func (w *EffectsDeliverWorker) Timeout(*river.Job[effects.DeliverArgs]) time.Duration {
	return time.Minute
}

// NextRetry is exponential with jitter, capped at effector.MaxRetryDelay.
func (w *EffectsDeliverWorker) NextRetry(job *river.Job[effects.DeliverArgs]) time.Time {
	return time.Now().Add(deliveryBackoff(job.Attempt))
}

// Work implements river.Worker.
func (w *EffectsDeliverWorker) Work(ctx context.Context, job *river.Job[effects.DeliverArgs]) error {
	out := w.deliverer.Deliver(ctx, job.Args.EffectID, job.Args.Generation, job.Attempt, job.CreatedAt, job.Attempt >= job.MaxAttempts)
	switch out.Next {
	case effector.Snooze:
		return river.JobSnooze(effector.NotReadySnooze)
	case effector.Retry:
		return out.Err
	default:
		return nil
	}
}

// deliveryBackoff is 2^attempt seconds with ±10% jitter, capped at effector.MaxRetryDelay.
func deliveryBackoff(attempt int) time.Duration {
	if attempt < 1 {
		attempt = 1
	}
	d := effector.MaxRetryDelay
	if attempt < 12 {
		d = min(time.Duration(1<<attempt)*time.Second, effector.MaxRetryDelay)
	}
	jitter := time.Duration(rand.Int64N(int64(d)/5+1)) - d/10
	return min(d+jitter, effector.MaxRetryDelay)
}

// EffectorVerifyWorker sends effector.verify to an agent's base URL until it answers.
type EffectorVerifyWorker struct {
	river.WorkerDefaults[effector.VerifyArgs]
	deliverer *effector.Deliverer
}

// NextRetry backs off exponentially up to 5 minutes; registrations and heartbeats enqueue
// verification again while the agent is pending-verify.
func (w *EffectorVerifyWorker) NextRetry(job *river.Job[effector.VerifyArgs]) time.Time {
	d := 5 * time.Minute
	if job.Attempt < 9 {
		d = min(time.Duration(1<<job.Attempt)*time.Second, d)
	}
	return time.Now().Add(d)
}

// Work implements river.Worker.
func (w *EffectorVerifyWorker) Work(ctx context.Context, job *river.Job[effector.VerifyArgs]) error {
	return w.deliverer.Verify(ctx, job.Args.AgentID)
}

// riverEffectScheduler enqueues the engine's jobs with the River client, once it exists.
type riverEffectScheduler struct {
	client *river.Client[pgx.Tx]
}

func (s *riverEffectScheduler) insert(ctx context.Context, args river.JobArgs, opts *river.InsertOpts) error {
	if s.client == nil {
		return fmt.Errorf("river client not initialized")
	}
	_, err := s.client.Insert(ctx, args, opts)
	return err
}

// EnqueueTick schedules effects.tick at `at`; one per (effect, time).
func (s *riverEffectScheduler) EnqueueTick(ctx context.Context, effectID uuid.UUID, at time.Time) error {
	return s.insert(ctx, effects.TickArgs{EffectID: effectID, At: at}, &river.InsertOpts{
		Queue: EffectsQueue, MaxAttempts: 10, ScheduledAt: at,
		UniqueOpts: river.UniqueOpts{ByArgs: true},
	})
}

// deliverMaxAttempts is above the attempts 24h of capped backoff takes (about 35); the 24h
// limit is what gives up.
const deliverMaxAttempts = 50

// EnqueueDeliver enqueues effects.deliver for one generation; one per (effect, generation).
func (s *riverEffectScheduler) EnqueueDeliver(ctx context.Context, effectID uuid.UUID, generation int64) error {
	return s.insert(ctx, effects.DeliverArgs{EffectID: effectID, Generation: generation}, &river.InsertOpts{
		Queue: EffectsQueue, MaxAttempts: deliverMaxAttempts,
		UniqueOpts: river.UniqueOpts{ByArgs: true},
	})
}

// EnqueueEffectorVerify enqueues effector.verify for an agent; at most one per agent per
// minute.
func (s *riverEffectScheduler) EnqueueEffectorVerify(ctx context.Context, agentID uuid.UUID) error {
	return s.insert(ctx, effector.VerifyArgs{AgentID: agentID}, &river.InsertOpts{
		Queue: EffectsQueue, MaxAttempts: 10,
		UniqueOpts: river.UniqueOpts{ByArgs: true, ByPeriod: time.Minute},
	})
}

// EnqueueEffectDeliver is EnqueueDeliver (effector.Jobs).
func (s *riverEffectScheduler) EnqueueEffectDeliver(ctx context.Context, effectID uuid.UUID, generation int64) error {
	return s.EnqueueDeliver(ctx, effectID, generation)
}

// EnqueueBackfill enqueues rules.backfill for a rule or one action.
func (s *riverEffectScheduler) EnqueueBackfill(ctx context.Context, ruleID uuid.UUID, actionID *uuid.UUID) error {
	return s.insert(ctx, rules.BackfillArgs{RuleID: ruleID, RuleActionID: actionID}, &river.InsertOpts{Queue: RulesQueue, MaxAttempts: 5})
}

// effectorsEnabled reports whether the rule engine runs: effectors are on (a signing key).
func effectorsEnabled(cfg *config.Config) bool {
	return cfg != nil && cfg.Effector.Enabled()
}

// newEffectsEngine builds the effect engine from config.
func newEffectsEngine(db *gorm.DB, cfg *config.Config, scheduler effects.Scheduler, logger *zap.SugaredLogger) (*effects.Engine, error) {
	env, err := rules.NewEvidenceEnv(cfg.Effector.CostLimit())
	if err != nil {
		return nil, err
	}
	staleAfter := config.DefaultAgentsConfig().InstanceStaleAfter
	if cfg.Agents != nil && cfg.Agents.InstanceStaleAfter > 0 {
		staleAfter = cfg.Agents.InstanceStaleAfter
	}
	return effects.NewEngine(db, env, scheduler, staleAfter, logger), nil
}

// registerEffectorWorkers adds the rule engine's workers and returns its periodic jobs.
func registerEffectorWorkers(workers *river.Workers, db *gorm.DB, pool *pgxpool.Pool, engine *effects.Engine, deliverer *effector.Deliverer, logger *zap.SugaredLogger) []*river.PeriodicJob {
	river.AddWorker(workers, NewDomainEventsDispatchWorker(pool, logger))
	river.AddWorker(workers, NewDomainEventsPruneWorker(db, logger))
	river.AddWorker(workers, NewEffectsPruneWorker(db, logger))
	river.AddWorker(workers, &RulesSweepWorker{engine: engine})
	river.AddWorker(workers, &RulesEvaluateSubjectWorker{engine: engine})
	river.AddWorker(workers, &RulesBackfillWorker{engine: engine})
	river.AddWorker(workers, &EffectsTickWorker{engine: engine})
	river.AddWorker(workers, &EffectsDeliverWorker{deliverer: deliverer})
	river.AddWorker(workers, &EffectorVerifyWorker{deliverer: deliverer})
	return domainEventsPeriodicJobs()
}

// addEffectorQueues adds the rule engine's queues.
func addEffectorQueues(riverConfig *river.Config) {
	riverConfig.Queues[RulesQueue] = river.QueueConfig{MaxWorkers: 5}
	riverConfig.Queues[EffectsQueue] = river.QueueConfig{MaxWorkers: 10}
}

// EffectsEngine is the rule lifecycle the API applies rule changes through, or nil when
// effectors (or the worker service) are off.
func (s *Service) EffectsEngine() rules.Lifecycle {
	if s.effectsEngine == nil {
		return nil
	}
	return s.effectsEngine
}

// EffectorRuntime is the effector rule engine with its workers and periodic jobs, as the
// worker service runs it.
type EffectorRuntime struct {
	// Engine is the rule lifecycle the rule routes apply changes through.
	Engine *effects.Engine
	// Periodic are the periodic jobs to add to the River config.
	Periodic  []*river.PeriodicJob
	scheduler *riverEffectScheduler
}

// NewEffectorRuntime registers the effector workers on workers. signer nil loads
// CCF_EFFECTOR_SIGNING_KEY. Call SetClient once the River client exists.
func NewEffectorRuntime(workers *river.Workers, db *gorm.DB, pool *pgxpool.Pool, cfg *config.Config, signer *effector.Signer, logger *zap.SugaredLogger) (*EffectorRuntime, error) {
	scheduler := &riverEffectScheduler{}
	engine, err := newEffectsEngine(db, cfg, scheduler, logger)
	if err != nil {
		return nil, fmt.Errorf("effects engine: %w", err)
	}
	if signer == nil {
		if signer, err = effector.LoadSigner(cfg.Effector); err != nil {
			return nil, fmt.Errorf("effect deliveries: %w", err)
		}
	}
	deliverer := effector.NewDeliverer(db, effector.NewClient(signer, cfg.Effector.DeliveryTimeout), cfg.WebBaseURL, logger)
	periodic := registerEffectorWorkers(workers, db, pool, engine, deliverer, logger)
	return &EffectorRuntime{Engine: engine, Periodic: periodic, scheduler: scheduler}, nil
}

// SetClient sets the River client jobs are enqueued with.
func (r *EffectorRuntime) SetClient(client *river.Client[pgx.Tx]) { r.scheduler.client = client }

// Jobs enqueues effector verification and deliveries.
func (r *EffectorRuntime) Jobs() effector.Jobs { return r.scheduler }

// AddEffectorQueues adds the rule engine's queues to a River config.
func AddEffectorQueues(riverConfig *river.Config) { addEffectorQueues(riverConfig) }

// EnqueueEffectorVerify enqueues effector.verify for an agent (effector.Jobs).
func (s *Service) EnqueueEffectorVerify(ctx context.Context, agentID uuid.UUID) error {
	if s.effectScheduler == nil || s.effectScheduler.client == nil {
		return fmt.Errorf("effectors are not running")
	}
	return s.effectScheduler.EnqueueEffectorVerify(ctx, agentID)
}

// EnqueueEffectDeliver enqueues effects.deliver for one generation (effector.Jobs).
func (s *Service) EnqueueEffectDeliver(ctx context.Context, effectID uuid.UUID, generation int64) error {
	if s.effectScheduler == nil || s.effectScheduler.client == nil {
		return fmt.Errorf("effectors are not running")
	}
	return s.effectScheduler.EnqueueDeliver(ctx, effectID, generation)
}

// EffectorJobs returns the service as effector.Jobs when effectors run, else nil.
func (s *Service) EffectorJobs() effector.Jobs {
	if s.effectsEngine == nil {
		return nil
	}
	return s
}
