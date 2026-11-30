package effects

import (
	"context"
	"fmt"
	"time"

	"github.com/compliance-framework/api/internal/service/outbox"
	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"github.com/compliance-framework/api/internal/service/rules"
	"github.com/google/uuid"
	"gorm.io/gorm"
)

// Retention is how long effect history, deliveries, processed outbox rows and soft-deleted
// rules and rule actions are kept (docs/effectors/operations.md "Retention").
const Retention = 24 * time.Hour

// PruneResult counts what Prune deleted.
type PruneResult struct {
	History, Deliveries, DomainEvents, Rules, RuleActions int64
}

// Prune deletes effect history and deliveries recorded before olderThan, processed outbox
// rows processed before it, and rules and rule actions soft-deleted before it (with the
// effects they left behind).
func Prune(ctx context.Context, db *gorm.DB, olderThan time.Time) (PruneResult, error) {
	var res PruneResult
	db = db.WithContext(ctx)
	r := db.Where("at < ?", olderThan).Delete(&effectors.EffectHistory{})
	if r.Error != nil {
		return res, fmt.Errorf("prune effect history: %w", r.Error)
	}
	res.History = r.RowsAffected
	r = db.Where("at < ?", olderThan).Delete(&effectors.EffectDelivery{})
	if r.Error != nil {
		return res, fmt.Errorf("prune effect deliveries: %w", r.Error)
	}
	res.Deliveries = r.RowsAffected
	n, err := outbox.Prune(ctx, db, olderThan)
	if err != nil {
		return res, fmt.Errorf("prune domain events: %w", err)
	}
	res.DomainEvents = n

	err = db.Transaction(func(tx *gorm.DB) error {
		var ruleIDs, actionIDs []uuid.UUID
		if err := tx.Unscoped().Model(&effectors.Rule{}).Where("deleted_at IS NOT NULL AND deleted_at < ?", olderThan).Pluck("id", &ruleIDs).Error; err != nil {
			return err
		}
		q := tx.Unscoped().Model(&effectors.RuleAction{}).Where("deleted_at IS NOT NULL AND deleted_at < ?", olderThan)
		if len(ruleIDs) > 0 {
			q = tx.Unscoped().Model(&effectors.RuleAction{}).Where("(deleted_at IS NOT NULL AND deleted_at < ?) OR rule_id IN ?", olderThan, ruleIDs)
		}
		if err := q.Pluck("id", &actionIDs).Error; err != nil {
			return err
		}
		if len(actionIDs) > 0 {
			if err := tx.Where("rule_action_id IN ?", actionIDs).Delete(&effectors.Effect{}).Error; err != nil {
				return err
			}
			r := tx.Unscoped().Where("id IN ?", actionIDs).Delete(&effectors.RuleAction{})
			if r.Error != nil {
				return r.Error
			}
			res.RuleActions = r.RowsAffected
		}
		if len(ruleIDs) > 0 {
			if err := tx.Where("rule_id IN ?", ruleIDs).Delete(&effectors.Effect{}).Error; err != nil {
				return err
			}
			if err := tx.Where("rule_id IN ?", ruleIDs).Delete(&effectors.RuleSubjectMatch{}).Error; err != nil {
				return err
			}
			if err := tx.Where("rule_id IN ?", ruleIDs).Delete(&effectors.RuleError{}).Error; err != nil {
				return err
			}
			r := tx.Unscoped().Where("id IN ?", ruleIDs).Delete(&effectors.Rule{})
			if r.Error != nil {
				return r.Error
			}
			res.Rules = r.RowsAffected
		}
		return nil
	})
	if err != nil {
		return res, fmt.Errorf("prune deleted rules: %w", err)
	}
	return res, nil
}

// NowDependentRules returns the enabled rules whose `when` references now: their result can
// change without a write, so rules.sweep re-evaluates them.
func (e *Engine) NowDependentRules(ctx context.Context) ([]uuid.UUID, error) {
	var list []effectors.Rule
	if err := e.db.WithContext(ctx).Select("id", "when_expr").Where("enabled").Order("id").Find(&list).Error; err != nil {
		return nil, err
	}
	var out []uuid.UUID
	for _, r := range list {
		compiled, err := e.env.Compile(rules.ExprWhen, r.WhenExpr)
		if err != nil {
			continue
		}
		if compiled.UsesNow {
			out = append(out, r.ID)
		}
	}
	return out, nil
}
