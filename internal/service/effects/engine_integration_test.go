//go:build integration

package effects_test

import (
	"context"
	"encoding/json"
	"errors"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/compliance-framework/api/internal/service/effects"
	"github.com/compliance-framework/api/internal/service/relational"
	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"github.com/compliance-framework/api/internal/service/rules"
	"github.com/compliance-framework/api/internal/tests"
	"github.com/compliance-framework/api/sdk/types"
	oscalTypes_1_1_3 "github.com/defenseunicorns/go-oscal/src/types/oscal-1-1-3"
	"github.com/google/uuid"
	"github.com/stretchr/testify/suite"
	"gorm.io/datatypes"
	"gorm.io/gorm"
)

func TestEffectEngine(t *testing.T) {
	suite.Run(t, new(EngineSuite))
}

// fakeScheduler records the jobs the engine enqueues.
type fakeScheduler struct {
	mu         sync.Mutex
	ticks      []effects.TickArgs
	deliveries []effects.DeliverArgs
	backfills  []effects.BackfillRequest
}

func (f *fakeScheduler) EnqueueTick(_ context.Context, id uuid.UUID, at time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ticks = append(f.ticks, effects.TickArgs{EffectID: id, At: at})
	return nil
}

func (f *fakeScheduler) EnqueueDeliver(_ context.Context, id uuid.UUID, gen int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.deliveries = append(f.deliveries, effects.DeliverArgs{EffectID: id, Generation: gen})
	return nil
}

func (f *fakeScheduler) EnqueueBackfill(_ context.Context, ruleID uuid.UUID, actionID *uuid.UUID) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.backfills = append(f.backfills, effects.BackfillRequest{RuleID: ruleID, ActionID: actionID})
	return nil
}

func (f *fakeScheduler) lastTick(id uuid.UUID) *time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := len(f.ticks) - 1; i >= 0; i-- {
		if f.ticks[i].EffectID == id {
			at := f.ticks[i].At
			return &at
		}
	}
	return nil
}

type EngineSuite struct {
	tests.IntegrationTestSuite
	sched  *fakeScheduler
	engine *effects.Engine
	clock  time.Time
	agent  *relational.Agent
	rule   effectors.Rule
	t0     time.Time
}

func (s *EngineSuite) SetupTest() {
	s.Require().NoError(s.Migrator.Refresh())
	s.sched = &fakeScheduler{}
	env, err := rules.NewEvidenceEnv(0)
	s.Require().NoError(err)
	s.t0 = time.Date(2026, 11, 30, 9, 0, 0, 0, time.UTC)
	s.clock = s.t0
	s.engine = effects.NewEngine(s.DB, env, s.sched, 10*time.Minute, nil).WithClock(func() time.Time { return s.clock })
	s.agent = s.registerAgent("platform-notify")
	s.rule = s.createRule(10*time.Minute, `"slack-user:" + subject.labels["owner"]`, time.Hour, 2)
}

func (s *EngineSuite) registerAgent(name string) *relational.Agent {
	agent, err := s.CreateAgent(name)
	s.Require().NoError(err)
	instance := uuid.New()
	now := time.Now()
	s.Require().NoError(s.DB.Create(&effectors.AgentEffectorInstance{AgentID: *agent.ID, InstanceID: instance, RegisteredAt: now, HeartbeatAt: &now}).Error)
	s.Require().NoError(s.DB.Create(&effectors.EffectorAction{
		AgentID: *agent.ID, InstanceID: instance, Name: "notify-owner", Plugin: "slack", Effect: "notify",
		RuleKinds:     datatypes.NewJSONSlice([]string{"state"}),
		Targets:       datatypes.NewJSONType(types.EffectorActionTargets{Include: []string{"slack-user:*"}}),
		TargetSchemes: datatypes.NewJSONSlice([]types.EffectorTargetScheme{{Name: "slack-user", ValuePattern: "U[A-Z0-9]+"}}),
	}).Error)
	return agent
}

func (s *EngineSuite) createRule(forDur time.Duration, target string, repeat time.Duration, maxRepeats int) effectors.Rule {
	rule := effectors.Rule{
		Name: "failing evidence", Source: effectors.SourceEvidence, Kind: effectors.RuleKindState,
		WhenExpr: `subject.status == "not-satisfied"`, ForSeconds: int64(forDur / time.Second), Enabled: true,
		Actions: []effectors.RuleAction{{
			AgentID: *s.agent.ID, EffectorAction: "notify-owner", TargetExpr: &target,
			RepeatSeconds: int64(repeat / time.Second), MaxRepeats: maxRepeats, Status: effectors.RuleActionStatusOK,
		}},
	}
	s.Require().NoError(s.DB.Create(&rule).Error)
	return rule
}

// collect stores evidence for a stream, ending now.
func (s *EngineSuite) collect(stream uuid.UUID, owner, status string) {
	labels := []relational.Labels{}
	if owner != "" {
		labels = append(labels, relational.Labels{Name: "owner", Value: owner})
	}
	s.Require().NoError(s.DB.Create(&relational.Evidence{
		UUID: stream, Title: "stream " + owner, Start: s.clock.Add(-time.Second), End: s.clock,
		Status: datatypes.NewJSONType(oscalTypes_1_1_3.ObjectiveStatus{State: status}),
		Labels: labels,
	}).Error)
}

func (s *EngineSuite) evaluate(stream uuid.UUID) {
	s.Require().NoError(s.engine.EvaluateSubject(context.Background(), effectors.SourceEvidence, stream))
}

func (s *EngineSuite) at(d time.Duration) { s.clock = s.t0.Add(d) }

func (s *EngineSuite) effect(target string) effectors.Effect {
	var e effectors.Effect
	s.Require().NoError(s.DB.First(&e, "target_identity = ?", target).Error)
	return e
}

func (s *EngineSuite) tick(target string) {
	s.Require().NoError(s.engine.Tick(context.Background(), s.effect(target).ID))
}

func (s *EngineSuite) history(id uuid.UUID) []effectors.EffectHistory {
	var rows []effectors.EffectHistory
	s.Require().NoError(s.DB.Where("effect_id = ?", id).Order("generation").Find(&rows).Error)
	return rows
}

func (s *EngineSuite) deliveredGenerations(id uuid.UUID) []int64 {
	var out []int64
	for _, d := range s.sched.deliveries {
		if d.EffectID == id {
			out = append(out, d.Generation)
		}
	}
	return out
}

func (s *EngineSuite) TestLifecycle() {
	const alice = "slack-user:UALICE"
	a, b := uuid.New(), uuid.New()

	// A starts failing: the effect is pending inside `for`; nothing is delivered.
	s.collect(a, "UALICE", "not-satisfied")
	s.evaluate(a)
	e := s.effect(alice)
	s.Equal(effectors.EffectStatePending, e.State)
	s.Zero(e.Generation)
	s.Empty(s.sched.deliveries)
	s.Require().NotNil(s.sched.lastTick(e.ID))
	s.True(s.sched.lastTick(e.ID).Equal(s.t0.Add(10 * time.Minute)))

	// Another collection of the still-failing stream inside `for` changes nothing.
	s.at(5 * time.Minute)
	s.collect(a, "UALICE", "not-satisfied")
	s.evaluate(a)
	s.Equal(effectors.EffectStatePending, s.effect(alice).State)

	// `for` elapsed: activated.
	s.at(10 * time.Minute)
	s.tick(alice)
	e = s.effect(alice)
	s.Equal(effectors.EffectStateActive, e.State)
	s.Equal(int64(1), e.Generation)
	s.Equal(effects.TransitionActivated, e.Transition)
	s.True(s.sched.lastTick(e.ID).Equal(s.t0.Add(70*time.Minute)), "the next repeat is scheduled")

	// Re-evaluating an active effect whose subjects didn't change delivers nothing.
	s.at(30 * time.Minute)
	s.collect(a, "UALICE", "not-satisfied")
	s.evaluate(a)
	s.Equal(int64(1), s.effect(alice).Generation)

	// A repeat.
	s.at(70 * time.Minute)
	s.tick(alice)
	e = s.effect(alice)
	s.Equal(effects.TransitionRepeated, e.Transition)
	s.Equal(1, e.RepeatCount)

	// B joins Alice's effect: pending until its own `for` elapses, then updated with the
	// repeat count reset.
	s.at(80 * time.Minute)
	s.collect(b, "UALICE", "not-satisfied")
	s.evaluate(b)
	s.Equal(int64(2), s.effect(alice).Generation)
	s.at(90 * time.Minute)
	s.tick(alice)
	e = s.effect(alice)
	s.Equal(effects.TransitionUpdated, e.Transition)
	s.Equal(0, e.RepeatCount)
	s.Equal(int64(3), e.Generation)

	// One more repeat, then the second (last, max_repeats 2) repeat is itself delivered
	// as finished, with repeat-count 2.
	s.at(150 * time.Minute)
	s.tick(alice)
	e = s.effect(alice)
	s.Equal(effects.TransitionRepeated, e.Transition)
	s.Equal(1, e.RepeatCount)
	s.at(210 * time.Minute)
	s.tick(alice)
	e = s.effect(alice)
	s.Equal(effectors.EffectStateFinished, e.State)
	s.Equal(effects.TransitionFinished, e.Transition)
	s.Equal(2, e.RepeatCount)
	s.Equal(int64(5), e.Generation)

	// No more repeats: a later tick changes nothing.
	s.at(270 * time.Minute)
	s.tick(alice)
	s.Equal(int64(5), s.effect(alice).Generation)

	// A passes: B still holds. Delivered as updated (A left) and still finished, with the
	// repeat count kept.
	s.at(280 * time.Minute)
	s.collect(a, "UALICE", "satisfied")
	s.evaluate(a)
	e = s.effect(alice)
	s.Equal(effectors.EffectStateFinished, e.State)
	s.Equal(effects.TransitionUpdated, e.Transition)
	s.Equal(2, e.RepeatCount)
	s.Equal(int64(6), e.Generation)

	// Still no repeats after that update.
	s.at(340 * time.Minute)
	s.tick(alice)
	s.Equal(int64(6), s.effect(alice).Generation)

	// B passes: cleared.
	s.at(350 * time.Minute)
	s.collect(b, "UALICE", "satisfied")
	s.evaluate(b)
	e = s.effect(alice)
	s.Equal(effectors.EffectStateInactive, e.State)
	s.Equal(effects.TransitionCleared, e.Transition)
	s.Equal(int64(7), e.Generation)

	s.Equal([]int64{1, 2, 3, 4, 5, 6, 7}, s.deliveredGenerations(e.ID))
	h := s.history(e.ID)
	s.Require().Len(h, 7)
	transitions := []string{}
	for _, row := range h {
		transitions = append(transitions, row.Transition)
	}
	s.Equal([]string{"activated", "repeated", "updated", "repeated", "finished", "updated", "cleared"}, transitions)
	s.Equal(2, h[4].RepeatCount, "the finished delivery is repeat 2 of 2")
	s.Equal([]string{a.String()}, []string(h[0].Entered))
	s.Equal([]string{b.String()}, []string(h[2].Entered))
	s.Equal([]string{a.String()}, []string(h[5].Left))
	s.Equal(effectors.EffectStateFinished, h[5].State)
	s.Equal([]string{b.String()}, []string(h[6].Left))

	var matches int64
	s.Require().NoError(s.DB.Model(&effectors.RuleSubjectMatch{}).Count(&matches).Error)
	s.Zero(matches)
}

func (s *EngineSuite) TestFinishedEffectActsAgainWhenASubjectEnters() {
	rule := s.rule
	s.Require().NoError(s.DB.Model(&effectors.RuleAction{}).Where("rule_id = ?", rule.ID).Update("max_repeats", 0).Error)
	s.Require().NoError(s.DB.Model(&effectors.RuleAction{}).Where("rule_id = ?", rule.ID).Update("repeat_seconds", 0).Error)
	s.Require().NoError(s.DB.Model(&effectors.Rule{}).Where("id = ?", rule.ID).Update("for_seconds", 0).Error)
	const alice = "slack-user:UALICE"
	a, b := uuid.New(), uuid.New()
	s.collect(a, "UALICE", "not-satisfied")
	s.evaluate(a)
	e := s.effect(alice)
	s.Equal(effectors.EffectStateActive, e.State, "no for: activated at once")
	s.Require().NoError(s.DB.Model(&effectors.Effect{}).Where("id = ?", e.ID).Update("state", effectors.EffectStateFinished).Error)

	s.at(time.Minute)
	s.collect(b, "UALICE", "not-satisfied")
	s.evaluate(b)
	e = s.effect(alice)
	s.Equal(effectors.EffectStateActive, e.State)
	s.Equal(effects.TransitionActivated, e.Transition)
	s.Equal(0, e.RepeatCount)
}

func (s *EngineSuite) TestFlappingInsideForNeverDelivers() {
	a := uuid.New()
	s.collect(a, "UALICE", "not-satisfied")
	s.evaluate(a)
	s.at(5 * time.Minute)
	s.collect(a, "UALICE", "satisfied")
	s.evaluate(a)
	e := s.effect("slack-user:UALICE")
	s.Equal(effectors.EffectStateInactive, e.State)

	s.at(10 * time.Minute)
	s.tick("slack-user:UALICE")
	s.Equal(effectors.EffectStateInactive, s.effect("slack-user:UALICE").State)
	s.Empty(s.sched.deliveries)

	// Failing again restarts `for` from now.
	s.at(20 * time.Minute)
	s.collect(a, "UALICE", "not-satisfied")
	s.evaluate(a)
	s.at(29 * time.Minute)
	s.tick("slack-user:UALICE")
	s.Equal(effectors.EffectStatePending, s.effect("slack-user:UALICE").State)
	s.at(30 * time.Minute)
	s.tick("slack-user:UALICE")
	s.Equal(effectors.EffectStateActive, s.effect("slack-user:UALICE").State)
}

func (s *EngineSuite) TestTargetChangeMovesTheSubject() {
	a := uuid.New()
	s.collect(a, "UALICE", "not-satisfied")
	s.evaluate(a)
	s.at(10 * time.Minute)
	s.tick("slack-user:UALICE")

	// The owner label changes: A leaves Alice's effect and enters Bob's. A has matched
	// since t0, so it counts for Bob at once.
	s.at(20 * time.Minute)
	s.collect(a, "UBOB", "not-satisfied")
	s.evaluate(a)
	alice := s.effect("slack-user:UALICE")
	s.Equal(effectors.EffectStateInactive, alice.State)
	s.Equal(effects.TransitionCleared, alice.Transition)
	bob := s.effect("slack-user:UBOB")
	s.Equal(effectors.EffectStateActive, bob.State)
	s.Equal(effects.TransitionActivated, bob.Transition)
}

func (s *EngineSuite) TestDelayIsPerAction() {
	target := `"slack-user:" + subject.labels["owner"]`
	s.Require().NoError(s.DB.Create(&effectors.RuleAction{
		RuleID: s.rule.ID, AgentID: *s.agent.ID, EffectorAction: "notify-owner", TargetExpr: &target,
		DelaySeconds: int64((7 * 24 * time.Hour) / time.Second),
	}).Error)
	a := uuid.New()
	s.collect(a, "UALICE", "not-satisfied")
	s.evaluate(a)
	s.at(10 * time.Minute)
	var list []effectors.Effect
	s.Require().NoError(s.DB.Order("created_at").Find(&list).Error)
	s.Require().Len(list, 2)
	for _, e := range list {
		s.Require().NoError(s.engine.Tick(context.Background(), e.ID))
	}
	states := map[uuid.UUID]string{}
	s.Require().NoError(s.DB.Find(&list).Error)
	for _, e := range list {
		states[e.RuleActionID] = e.State
	}
	s.Equal(effectors.EffectStateActive, states[s.rule.Actions[0].ID])
	pending := 0
	for _, st := range states {
		if st == effectors.EffectStatePending {
			pending++
		}
	}
	s.Equal(1, pending, "the delayed action waits 7 days more")
}

func (s *EngineSuite) TestDisableEnableDeleteRule() {
	a, b := uuid.New(), uuid.New()
	s.collect(a, "UALICE", "not-satisfied")
	s.evaluate(a)
	s.at(10 * time.Minute)
	s.tick("slack-user:UALICE")
	s.collect(b, "UBOB", "not-satisfied")
	s.evaluate(b) // pending

	rule := s.rule
	s.apply(rules.Change{Kind: rules.RuleDisabled, Rule: rule})
	alice := s.effect("slack-user:UALICE")
	s.Equal(effectors.EffectStateInactive, alice.State)
	s.Equal(effects.TransitionDisabled, alice.Transition)
	s.Equal(int64(2), alice.Generation)
	bob := s.effect("slack-user:UBOB")
	s.Equal(effectors.EffectStateInactive, bob.State)
	s.Zero(bob.Generation, "a pending effect was never delivered, so nothing is cleared")
	var matches, subjects int64
	s.Require().NoError(s.DB.Model(&effectors.RuleSubjectMatch{}).Count(&matches).Error)
	s.Require().NoError(s.DB.Model(&effectors.EffectSubject{}).Count(&subjects).Error)
	s.Zero(matches)
	s.Zero(subjects)

	// Enabling backfills: every stream is evaluated from scratch, with `for` again.
	s.sched.backfills = nil
	s.Require().NoError(s.DB.Model(&effectors.Rule{}).Where("id = ?", rule.ID).Update("enabled", true).Error)
	s.apply(rules.Change{Kind: rules.RuleEnabled, Rule: rule})
	s.Require().Len(s.sched.backfills, 1)
	s.at(20 * time.Minute)
	s.Require().NoError(s.engine.Backfill(context.Background(), rule.ID, nil))
	s.Equal(effectors.EffectStatePending, s.effect("slack-user:UALICE").State)
	s.Equal(effectors.EffectStatePending, s.effect("slack-user:UBOB").State)
	s.at(30 * time.Minute)
	s.tick("slack-user:UALICE")
	alice = s.effect("slack-user:UALICE")
	s.Equal(effectors.EffectStateActive, alice.State)
	s.Equal(int64(3), alice.Generation, "generations keep increasing across activations")

	// Deleting the rule removes its effects.
	s.Require().NoError(s.DB.Delete(&effectors.RuleAction{}, "rule_id = ?", rule.ID).Error)
	s.Require().NoError(s.DB.Delete(&effectors.Rule{}, "id = ?", rule.ID).Error)
	s.apply(rules.Change{Kind: rules.RuleDeleted, Rule: rule})
	alice = s.effect("slack-user:UALICE")
	s.Equal(effects.TransitionRemoved, alice.Transition)
	s.Equal(effectors.EffectStateInactive, alice.State)

	// The removed effect's document still builds (soft-deleted rule) as effect.clear.
	hook, _, err := effects.LoadWebhook(context.Background(), s.DB, alice.ID, "https://ccf.example")
	s.Require().NoError(err)
	s.Equal(types.EffectEventClear, hook.Type)
	s.Equal(rule.Name, hook.Effect.Rule.Name)
	s.Equal([]string{a.String()}, hook.Effect.Trigger.Changes.Left)
}

func (s *EngineSuite) apply(change rules.Change) {
	var after rules.AfterCommit
	s.Require().NoError(s.DB.Transaction(func(tx *gorm.DB) error {
		var err error
		after, err = s.engine.Apply(context.Background(), tx, change)
		return err
	}))
	s.Require().NoError(after(context.Background()))
}

func (s *EngineSuite) TestRepointAndDeleteAction() {
	a := uuid.New()
	s.collect(a, "UALICE", "not-satisfied")
	s.evaluate(a)
	s.at(10 * time.Minute)
	s.tick("slack-user:UALICE")
	old := s.effect("slack-user:UALICE")

	other := s.registerAgent("eu-notify")
	action := s.rule.Actions[0]
	action.AgentID = *other.ID
	s.Require().NoError(s.DB.Model(&effectors.RuleAction{}).Where("id = ?", action.ID).Update("agent_id", action.AgentID).Error)
	s.apply(rules.Change{Kind: rules.ActionRepointed, Rule: s.rule, Action: &action})

	var removed effectors.Effect
	s.Require().NoError(s.DB.First(&removed, "id = ?", old.ID).Error)
	s.Equal(effects.TransitionRemoved, removed.Transition)
	s.Equal(*s.agent.ID, removed.AgentID, "removed is delivered to the old agent")
	s.Require().Len(s.sched.backfills, 1)
	s.Equal(action.ID, *s.sched.backfills[0].ActionID)

	// The backfill starts the action from scratch on the new agent. A has matched since t0,
	// so it enters at once.
	s.at(20 * time.Minute)
	s.Require().NoError(s.engine.Backfill(context.Background(), s.rule.ID, &action.ID))
	var fresh effectors.Effect
	s.Require().NoError(s.DB.First(&fresh, "agent_id = ?", *other.ID).Error)
	s.Equal(effectors.EffectStateActive, fresh.State)
	s.Equal(int64(1), fresh.Generation)

	// An old tick for the removed effect is a no-op.
	s.Require().NoError(s.engine.Tick(context.Background(), old.ID))
	s.Require().NoError(s.DB.First(&removed, "id = ?", old.ID).Error)
	s.Equal(effects.TransitionRemoved, removed.Transition)

	s.Require().NoError(s.DB.Delete(&effectors.RuleAction{}, "id = ?", action.ID).Error)
	s.apply(rules.Change{Kind: rules.ActionDeleted, Rule: s.rule, Action: &action})
	s.Require().NoError(s.DB.First(&fresh, "id = ?", fresh.ID).Error)
	s.Equal(effects.TransitionRemoved, fresh.Transition)
	s.Equal(effectors.EffectStateInactive, fresh.State)
}

// Changing a rule action's params redelivers its active and finished effects (transition
// redelivered), and the document carries the new params.
func (s *EngineSuite) TestParamsChangeRedelivers() {
	alice, bob, carol := uuid.New(), uuid.New(), uuid.New()
	s.collect(alice, "UALICE", "not-satisfied")
	s.collect(bob, "UBOB", "not-satisfied")
	s.collect(carol, "UCAROL", "not-satisfied")
	s.evaluate(alice)
	s.evaluate(bob)
	s.evaluate(carol)
	s.at(10 * time.Minute)
	s.tick("slack-user:UALICE")
	s.tick("slack-user:UBOB")
	// Carol's evidence passes: her effect clears (inactive), and isn't redelivered.
	s.collect(carol, "UCAROL", "satisfied")
	s.evaluate(carol)
	s.tick("slack-user:UCAROL")
	// Bob's effect finishes (max 2 repeats).
	s.at(70 * time.Minute)
	s.tick("slack-user:UBOB")
	s.at(130 * time.Minute)
	s.tick("slack-user:UBOB")
	aliceEffect, bobEffect, carolEffect := s.effect("slack-user:UALICE"), s.effect("slack-user:UBOB"), s.effect("slack-user:UCAROL")
	s.Equal(effectors.EffectStateActive, aliceEffect.State)
	s.Equal(effectors.EffectStateFinished, bobEffect.State)
	s.NotEqual(effectors.EffectStateActive, carolEffect.State)
	s.NotEqual(effectors.EffectStateFinished, carolEffect.State)

	hook, _, err := effects.LoadWebhook(context.Background(), s.DB, aliceEffect.ID, "")
	s.Require().NoError(err)
	s.Equal(map[string]any{}, hook.Effect.Action.Params, "no params: {}")

	action := s.rule.Actions[0]
	action.Params = datatypes.JSON(`{"layout":"short"}`)
	s.Require().NoError(s.DB.Model(&effectors.RuleAction{}).Where("id = ?", action.ID).Update("params", action.Params).Error)
	before := len(s.sched.deliveries)
	s.apply(rules.Change{Kind: rules.ActionParamsChanged, Rule: s.rule, Action: &action, ParamsChanged: true})
	s.Empty(s.sched.backfills, "a params change doesn't re-evaluate")
	s.Len(s.sched.deliveries, before+2)

	for _, prev := range []effectors.Effect{aliceEffect, bobEffect} {
		now := s.effect(prev.TargetIdentity)
		s.Equal(prev.Generation+1, now.Generation, prev.TargetIdentity)
		s.Equal(effects.TransitionRedelivered, now.Transition)
		s.Equal(prev.State, now.State, "redelivery keeps the state")
		s.True(now.Held)
		s.Contains(s.deliveredGenerations(now.ID), now.Generation)
		hook, _, err := effects.LoadWebhook(context.Background(), s.DB, now.ID, "")
		s.Require().NoError(err)
		s.Equal(types.EffectEventApply, hook.Type)
		s.Equal(effects.TransitionRedelivered, hook.Effect.Transition)
		s.Equal(map[string]any{"layout": "short"}, hook.Effect.Action.Params)
	}
	s.Equal(carolEffect.Generation, s.effect("slack-user:UCAROL").Generation, "an inactive effect isn't redelivered")

	// Params changed with the timing: re-evaluated and redelivered.
	action.Params = datatypes.JSON(`{"layout":"detailed"}`)
	s.Require().NoError(s.DB.Model(&effectors.RuleAction{}).Where("id = ?", action.ID).Update("params", action.Params).Error)
	s.apply(rules.Change{Kind: rules.ActionChanged, Rule: s.rule, Action: &action, ParamsChanged: true})
	s.Len(s.sched.backfills, 1)
	s.Equal(aliceEffect.Generation+2, s.effect("slack-user:UALICE").Generation)

	// A timing change alone doesn't redeliver.
	s.apply(rules.Change{Kind: rules.ActionChanged, Rule: s.rule, Action: &action})
	s.Equal(aliceEffect.Generation+2, s.effect("slack-user:UALICE").Generation)
}

func (s *EngineSuite) TestEvaluationErrorsAreRecorded() {
	noOwner, badOwner := uuid.New(), uuid.New()
	s.collect(noOwner, "", "not-satisfied")
	s.collect(badOwner, "bob", "not-satisfied")
	s.evaluate(noOwner)
	s.evaluate(badOwner)
	s.evaluate(noOwner)

	var errs []effectors.RuleError
	s.Require().NoError(s.DB.Order("subject_id").Find(&errs).Error)
	s.Require().Len(errs, 2)
	bySubject := map[uuid.UUID]effectors.RuleError{}
	for _, e := range errs {
		bySubject[e.SubjectID] = e
	}
	s.Contains(bySubject[noOwner].Error, "no such key")
	s.Equal(int64(2), bySubject[noOwner].Count)
	s.Contains(bySubject[badOwner].Error, "must match")
	var effectCount int64
	s.Require().NoError(s.DB.Model(&effectors.Effect{}).Count(&effectCount).Error)
	s.Zero(effectCount, "no target, no effect")

	// A failing when counts as no match.
	s.Require().NoError(s.DB.Model(&effectors.Rule{}).Where("id = ?", s.rule.ID).Update("when_expr", `subject.labels["missing"] == "x"`).Error)
	s.evaluate(noOwner)
	var whenErr effectors.RuleError
	s.Require().NoError(s.DB.First(&whenErr, "rule_action_id IS NULL").Error)
	s.Equal(noOwner, whenErr.SubjectID)
}

func (s *EngineSuite) TestBackfillAndDocument() {
	streams := []uuid.UUID{uuid.New(), uuid.New(), uuid.New()}
	for i, id := range streams {
		status := "not-satisfied"
		if i == 2 {
			status = "satisfied"
		}
		s.collect(id, "UALICE", status)
	}
	s.Require().NoError(s.engine.Backfill(context.Background(), s.rule.ID, nil))
	s.at(10 * time.Minute)
	s.tick("slack-user:UALICE")
	e := s.effect("slack-user:UALICE")
	s.Equal(effectors.EffectStateActive, e.State)

	hook, _, err := effects.LoadWebhook(context.Background(), s.DB, e.ID, "https://ccf.example")
	s.Require().NoError(err)
	s.Equal(types.EffectEventApply, hook.Type)
	doc := hook.Effect
	s.Equal(int64(1), doc.Generation)
	s.Equal("notify", doc.Action.Effect)
	s.Equal("UALICE", doc.Target.Value)
	s.Require().Len(doc.Trigger.Subjects, 2)
	got := []string{doc.Trigger.Subjects[0].ID, doc.Trigger.Subjects[1].ID}
	sort.Strings(got)
	want := []string{streams[0].String(), streams[1].String()}
	sort.Strings(want)
	s.Equal(want, got)
	s.Equal("stream UALICE", doc.Trigger.Subjects[0].Title)
	var subjectDoc map[string]any
	s.Require().NoError(json.Unmarshal(doc.Trigger.Subjects[0].Document, &subjectDoc))
	s.Equal("not-satisfied", subjectDoc["status"])
	s.ElementsMatch(want, doc.Trigger.Changes.Entered)
	s.Equal("https://ccf.example/rules/"+s.rule.ID.String()+"/effects/"+e.ID.String(), doc.Links["ui"])

	_, _, err = effects.LoadWebhook(context.Background(), s.DB, uuid.New(), "")
	s.ErrorIs(err, effects.ErrEffectNotFound)
}

func (s *EngineSuite) TestDisabledRulesAreNotEvaluated() {
	s.Require().NoError(s.DB.Model(&effectors.Rule{}).Where("id = ?", s.rule.ID).Update("enabled", false).Error)
	a := uuid.New()
	s.collect(a, "UALICE", "not-satisfied")
	s.evaluate(a)
	s.Require().NoError(s.engine.Backfill(context.Background(), s.rule.ID, nil))
	var count int64
	s.Require().NoError(s.DB.Model(&effectors.Effect{}).Count(&count).Error)
	s.Zero(count)
}

func (s *EngineSuite) countRows(model any) int64 {
	var n int64
	s.Require().NoError(s.DB.Model(model).Count(&n).Error)
	return n
}

// Disabling a rule locks it; an evaluation or backfill that starts meanwhile waits, then
// sees it disabled and writes nothing for it.
func (s *EngineSuite) TestEvaluationWaitsForADisableAndSkipsTheRule() {
	ctx := context.Background()
	s.Require().NoError(s.DB.Model(&effectors.Rule{}).Where("id = ?", s.rule.ID).Update("for_seconds", 0).Error)
	a := uuid.New()
	s.collect(a, "UALICE", "not-satisfied")

	tx := s.DB.Begin()
	defer tx.Rollback()
	s.Require().NoError(tx.Model(&effectors.Rule{}).Where("id = ?", s.rule.ID).Update("enabled", false).Error)
	_, err := s.engine.Apply(ctx, tx, rules.Change{Kind: rules.RuleDisabled, Rule: s.rule})
	s.Require().NoError(err)

	done := make(chan error, 2)
	go func() { done <- s.engine.EvaluateSubject(ctx, effectors.SourceEvidence, a) }()
	go func() { done <- s.engine.Backfill(ctx, s.rule.ID, nil) }()
	select {
	case err := <-done:
		s.Failf("an evaluation finished while the disable held the rule", "err: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	s.Require().NoError(tx.Commit().Error)
	for range 2 {
		select {
		case err := <-done:
			s.Require().NoError(err)
		case <-time.After(10 * time.Second):
			s.FailNow("evaluation still blocked after the disable committed")
		}
	}

	s.Zero(s.countRows(&effectors.RuleSubjectMatch{}), "no match written for a disabled rule")
	s.Zero(s.countRows(&effectors.EffectSubject{}), "no subject joined an effect of a disabled rule")
	s.Empty(s.sched.deliveries)
}

// failingScheduler fails every enqueue.
type failingScheduler struct{}

func (failingScheduler) EnqueueTick(context.Context, uuid.UUID, time.Time) error {
	return errors.New("queue down")
}

func (failingScheduler) EnqueueDeliver(context.Context, uuid.UUID, int64) error {
	return errors.New("queue down")
}

func (failingScheduler) EnqueueBackfill(context.Context, uuid.UUID, *uuid.UUID) error {
	return errors.New("queue down")
}

func (s *EngineSuite) engineJobs(processed bool) []effectors.DomainEvent {
	var rows []effectors.DomainEvent
	q := s.DB.Where("source = ?", effectors.SourceEngine).Order("id")
	if processed {
		q = q.Where("processed_at IS NOT NULL")
	} else {
		q = q.Where("processed_at IS NULL")
	}
	s.Require().NoError(q.Find(&rows).Error)
	return rows
}

// The engine writes its jobs to the outbox with the transaction that decided them: once
// enqueued they're marked processed, and when the enqueue fails they stay for the
// dispatcher, the evaluation still succeeding.
func (s *EngineSuite) TestJobsAreWrittenToTheOutbox() {
	a := uuid.New()
	s.collect(a, "UALICE", "not-satisfied")
	s.evaluate(a)
	s.Empty(s.engineJobs(false))
	s.Len(s.engineJobs(true), 1, "the tick at the end of `for`, enqueued")

	env, err := rules.NewEvidenceEnv(0)
	s.Require().NoError(err)
	failing := effects.NewEngine(s.DB, env, failingScheduler{}, 10*time.Minute, nil).WithClock(func() time.Time { return s.clock })
	s.at(10 * time.Minute)
	s.Require().NoError(failing.Tick(context.Background(), s.effect("slack-user:UALICE").ID))
	e := s.effect("slack-user:UALICE")
	s.Equal(int64(1), e.Generation)

	pending := s.engineJobs(false)
	s.Require().Len(pending, 2, "the delivery and the next repeat's tick")
	byKind := map[string]effectors.DomainEvent{}
	for _, row := range pending {
		byKind[row.Kind] = row
	}
	deliver := byKind[effectors.DomainEventEffectDeliver]
	s.Equal(e.ID, deliver.SubjectID)
	var dp effects.DeliverPayload
	s.Require().NoError(json.Unmarshal(deliver.Payload, &dp))
	s.Equal(int64(1), dp.Generation)
	tick := byKind[effectors.DomainEventEffectTick]
	var tp effects.TickPayload
	s.Require().NoError(json.Unmarshal(tick.Payload, &tp))
	s.True(tp.At.Equal(s.t0.Add(70*time.Minute)), "next repeat at %s", tp.At)

	// A rule change's jobs (a backfill) are written with the change too.
	var after rules.AfterCommit
	s.Require().NoError(s.DB.Transaction(func(tx *gorm.DB) error {
		var err error
		after, err = failing.Apply(context.Background(), tx, rules.Change{Kind: rules.RuleTriggerChanged, Rule: s.rule})
		return err
	}))
	s.Error(after(context.Background()))
	backfills := 0
	for _, row := range s.engineJobs(false) {
		if row.Kind == effectors.DomainEventRuleBackfill {
			backfills++
			s.Equal(s.rule.ID, row.SubjectID)
		}
	}
	s.Equal(1, backfills)
}

// rules.sweep re-evaluates only subjects whose result depends on now: a failing stream
// that isn't stale yet is watched, a passing one isn't, and once it's stale it matches.
func (s *EngineSuite) TestSweepReevaluatesNowDependentSubjects() {
	bob := "slack-user:UBOB"
	stale := effectors.Rule{
		Name: "stale failing evidence", Source: effectors.SourceEvidence, Kind: effectors.RuleKindState,
		WhenExpr: `subject.status == "not-satisfied" && now - subject.end > duration("1h")`, Enabled: true,
		Actions: []effectors.RuleAction{{AgentID: *s.agent.ID, EffectorAction: "notify-owner", TargetIdentity: &bob, Status: effectors.RuleActionStatusOK}},
	}
	s.Require().NoError(s.DB.Create(&stale).Error)

	failing, passing := uuid.New(), uuid.New()
	s.collect(failing, "UALICE", "not-satisfied")
	s.collect(passing, "UALICE", "satisfied")
	s.evaluate(failing)
	s.evaluate(passing)

	var watches []effectors.RuleSubjectWatch
	s.Require().NoError(s.DB.Find(&watches).Error)
	s.Require().Len(watches, 1, "only the failing stream can start matching as time passes")
	s.Equal(failing, watches[0].SubjectID)
	s.Equal(stale.ID, watches[0].RuleID)

	// A backfill of the rule is running: the sweep leaves it alone.
	s.at(2 * time.Hour)
	res, err := s.engine.Sweep(context.Background(), map[uuid.UUID]struct{}{stale.ID: {}})
	s.Require().NoError(err)
	s.Equal(effects.SweepResult{}, res)

	res, err = s.engine.Sweep(context.Background(), nil)
	s.Require().NoError(err)
	s.Equal(effects.SweepResult{Rules: 1, Subjects: 1}, res)
	var match effectors.RuleSubjectMatch
	s.Require().NoError(s.DB.First(&match, "rule_id = ? AND subject_id = ?", stale.ID, failing).Error)
	s.True(match.NowDependent, "the match is swept too")
	s.Zero(s.countRows(&effectors.RuleSubjectWatch{}))
	s.Equal(effectors.EffectStateActive, s.effect(bob).State)

	// The status-only rule wasn't re-evaluated by the sweep (its effect is still pending).
	s.Equal(effectors.EffectStatePending, s.effect("slack-user:UALICE").State)
}
