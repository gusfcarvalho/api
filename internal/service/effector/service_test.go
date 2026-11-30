package effector

import (
	"testing"

	"github.com/compliance-framework/api/sdk/types"
	"github.com/stretchr/testify/require"
)

func TestHeldDigestMatchesTheAgentVector(t *testing.T) {
	// The agent's pinned vector (agent internal/effector/runtime_test.go): sha256("a 2\nb 5\nc 1\n").
	got := HeldDigest([]HeldPair{{ID: "c", Generation: 1}, {ID: "a", Generation: 2}, {ID: "b", Generation: 5}})
	require.Equal(t, "sha256:7b423cd736ec8fb0c21dd1f16d577b85986648ed3df0d7b785543dca39ab5945", got)
	// An empty set hashes the empty string.
	require.Equal(t, "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", HeldDigest(nil))
}

func TestMergeRefs(t *testing.T) {
	stored := map[string]any{"ts": "1", "channel": "C1", "keep": true}
	got := MergeRefs(stored, map[string]any{"ts": "2", "channel": nil, "new": 3})
	require.Equal(t, map[string]any{"ts": "2", "keep": true, "new": 3}, got)
	require.Equal(t, stored, MergeRefs(stored, nil))
}

func TestValidateStatusReport(t *testing.T) {
	require.NoError(t, ValidateStatusReport(types.EffectStatusReport{Generation: 1, Status: types.EffectStatusWaiting,
		Links: []types.EffectLink{{Rel: "pull-request", Href: "https://github.com/acme/infra/pull/91"}}}))
	var verr *ValidationError
	require.ErrorAs(t, ValidateStatusReport(types.EffectStatusReport{Generation: 0, Status: "nope",
		Links: []types.EffectLink{{Rel: "", Href: "javascript:alert(1)"}}}), &verr)
	require.Contains(t, verr.Fields, "generation")
	require.Contains(t, verr.Fields, "status")
	require.Contains(t, verr.Fields, "links[0].href")
	require.Contains(t, verr.Fields, "links[0].rel")
}

func TestCheckBaseURL(t *testing.T) {
	got, err := CheckBaseURL("HTTPS://Agent.Example:443/", false)
	require.NoError(t, err)
	require.Equal(t, "https://agent.example", got)
	_, err = CheckBaseURL("http://agent.example", false)
	require.Error(t, err)
	got, err = CheckBaseURL("http://agent.example:80", true)
	require.NoError(t, err)
	require.Equal(t, "http://agent.example", got)
	_, err = CheckBaseURL("https://agent.example/?x=1", true)
	require.Error(t, err)
}
