package worker

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/compliance-framework/api/internal/service/effects"
	"github.com/google/uuid"
	"github.com/riverqueue/river"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTickWait(t *testing.T) {
	now := time.Date(2026, 11, 30, 9, 0, 0, 0, time.UTC)
	assert.Equal(t, 1500*time.Millisecond, tickWait(now.Add(1500*time.Millisecond), now))
	assert.Zero(t, tickWait(now, now))
	assert.Zero(t, tickWait(now.Add(-time.Second), now))
}

// A tick that runs before its time snoozes instead of running the state machine (which
// would find nothing due and re-schedule an identical, deduplicated tick).
func TestEffectsTickWorkerSnoozesWhenEarly(t *testing.T) {
	w := &EffectsTickWorker{} // no engine: an early tick must not reach it
	err := w.Work(context.Background(), &river.Job[effects.TickArgs]{Args: effects.TickArgs{EffectID: uuid.New(), At: time.Now().Add(time.Minute)}})
	var snooze *river.JobSnoozeError
	require.True(t, errors.As(err, &snooze), "got %v", err)
	assert.InDelta(t, time.Minute, snooze.Duration, float64(5*time.Second))
}
