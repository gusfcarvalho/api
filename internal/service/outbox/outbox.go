// Package outbox writes and dispatches domain events (docs/effectors/triggers.md, Pipeline).
//
// Producers record that a subject changed in the same transaction as the change, so a
// crash can't lose an event or report one for a rolled-back change. A periodic dispatcher
// claims unprocessed rows, turns each distinct subject into one rule evaluation, and marks
// the rows processed, all in one transaction.
package outbox

import (
	"context"
	"fmt"
	"time"

	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"gorm.io/gorm"
)

// DefaultBatchSize is how many rows one dispatch claims.
const DefaultBatchSize = 500

// Retention is how long processed rows are kept.
const Retention = 24 * time.Hour

// Write records that a subject of source changed. Call it inside the producer's transaction.
func Write(tx *gorm.DB, source, kind string, subjectID uuid.UUID, at time.Time) error {
	event := effectors.DomainEvent{Source: source, Kind: kind, SubjectID: subjectID, OccurredAt: at.UTC()}
	if err := tx.Create(&event).Error; err != nil {
		return fmt.Errorf("write domain event: %w", err)
	}
	return nil
}

// SubjectChanged records that an evidence stream (or another source's subject) changed.
func SubjectChanged(tx *gorm.DB, source string, subjectID uuid.UUID) error {
	return Write(tx, source, effectors.DomainEventSubjectChanged, subjectID, time.Now())
}

// Subject is one distinct (source, subject) a dispatch found.
type Subject struct {
	Source    string
	SubjectID uuid.UUID
}

// EnqueueFunc enqueues one evaluation per subject inside the dispatch transaction (River's
// InsertManyTx), so the jobs commit with the rows being marked processed.
type EnqueueFunc func(ctx context.Context, tx pgx.Tx, subjects []Subject) error

// Dispatch claims up to limit unprocessed rows (FOR UPDATE SKIP LOCKED, so concurrent
// dispatchers don't block each other), enqueues one evaluation per distinct subject of a
// source with enabled rules, and marks the rows processed. Rows of sources without enabled
// rules are marked processed without enqueuing anything. It returns how many rows it
// claimed; a full batch means there may be more.
func Dispatch(ctx context.Context, tx pgx.Tx, limit int, now time.Time, enqueue EnqueueFunc) (int, error) {
	if limit <= 0 {
		limit = DefaultBatchSize
	}
	rows, err := tx.Query(ctx, `
		SELECT id, source, subject_id FROM ccf_domain_events
		WHERE processed_at IS NULL
		ORDER BY id
		LIMIT $1
		FOR UPDATE SKIP LOCKED`, limit)
	if err != nil {
		return 0, fmt.Errorf("claim domain events: %w", err)
	}
	var ids []int64
	var subjects []Subject
	seen := map[Subject]struct{}{}
	for rows.Next() {
		var id int64
		var s Subject
		if err := rows.Scan(&id, &s.Source, &s.SubjectID); err != nil {
			rows.Close()
			return 0, fmt.Errorf("scan domain event: %w", err)
		}
		ids = append(ids, id)
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			subjects = append(subjects, s)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, fmt.Errorf("read domain events: %w", err)
	}
	if len(ids) == 0 {
		return 0, nil
	}

	active, err := sourcesWithEnabledRules(ctx, tx)
	if err != nil {
		return 0, err
	}
	toEvaluate := subjects[:0:0]
	for _, s := range subjects {
		if _, ok := active[s.Source]; ok {
			toEvaluate = append(toEvaluate, s)
		}
	}
	if len(toEvaluate) > 0 {
		if err := enqueue(ctx, tx, toEvaluate); err != nil {
			return 0, fmt.Errorf("enqueue evaluations: %w", err)
		}
	}

	if _, err := tx.Exec(ctx, `UPDATE ccf_domain_events SET processed_at = $1 WHERE id = ANY($2)`, now.UTC(), ids); err != nil {
		return 0, fmt.Errorf("mark domain events processed: %w", err)
	}
	return len(ids), nil
}

func sourcesWithEnabledRules(ctx context.Context, tx pgx.Tx) (map[string]struct{}, error) {
	rows, err := tx.Query(ctx, `SELECT DISTINCT source FROM ccf_rules WHERE enabled AND deleted_at IS NULL`)
	if err != nil {
		return nil, fmt.Errorf("list rule sources: %w", err)
	}
	defer rows.Close()
	out := map[string]struct{}{}
	for rows.Next() {
		var source string
		if err := rows.Scan(&source); err != nil {
			return nil, err
		}
		out[source] = struct{}{}
	}
	return out, rows.Err()
}

// Prune deletes rows processed before olderThan.
func Prune(ctx context.Context, db *gorm.DB, olderThan time.Time) (int64, error) {
	res := db.WithContext(ctx).Where("processed_at IS NOT NULL AND processed_at < ?", olderThan.UTC()).Delete(&effectors.DomainEvent{})
	if res.Error != nil {
		return 0, fmt.Errorf("prune domain events: %w", res.Error)
	}
	return res.RowsAffected, nil
}
