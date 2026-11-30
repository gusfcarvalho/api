package rules

import (
	"testing"

	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"github.com/compliance-framework/api/sdk/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/datatypes"
)

func TestParseDuration(t *testing.T) {
	cases := map[string]int64{
		"": 0, "0s": 0, "30m": 1800, "15m": 900, "24h": 86400, "7d": 604800, "1d12h": 129600, "90s": 90, " 2h ": 7200,
	}
	for in, want := range cases {
		got, err := ParseDuration(in)
		require.NoError(t, err, in)
		assert.Equal(t, want, got, in)
	}
	for _, bad := range []string{"soon", "-5m", "1.5s", "d", "5", "1d-2h", "9999d"} {
		_, err := ParseDuration(bad)
		assert.Error(t, err, bad)
	}
}

func TestFormatDuration(t *testing.T) {
	cases := map[int64]string{0: "", 90: "1m30s", 1800: "30m", 3600: "1h", 5400: "1h30m", 86400: "1d", 129600: "1d12h", 604800: "7d"}
	for in, want := range cases {
		assert.Equal(t, want, FormatDuration(in), in)
		back, err := ParseDuration(want)
		require.NoError(t, err)
		assert.Equal(t, in, back)
	}
}

func TestCheckTarget(t *testing.T) {
	action := &effectors.EffectorAction{
		Name:          "notify",
		Targets:       datatypes.NewJSONType(types.EffectorActionTargets{Include: []string{"slack-user:*"}, Exclude: []string{"slack-user:UBOT"}}),
		TargetSchemes: datatypes.NewJSONSlice([]types.EffectorTargetScheme{{Name: "slack-user", ValuePattern: "U[A-Z0-9]+"}}),
	}
	id, err := CheckTarget("slack-user:U123", action)
	require.NoError(t, err)
	assert.Equal(t, "U123", id.Value)
	for identity, want := range map[string]string{
		"slack-user:alice": "must match",
		"slack-user:UBOT":  "isn't allowed",
		"slack-channel:#x": "isn't one of the schemes",
		"nocolon":          "missing ':'",
		"Slack-user:U1":    "invalid",
	} {
		_, err := CheckTarget(identity, action)
		require.Error(t, err, identity)
		assert.Contains(t, err.Error(), want, identity)
	}
	_, err = CheckTarget("anything:goes", nil)
	assert.NoError(t, err, "without a registered action only the grammar is checked")
}
