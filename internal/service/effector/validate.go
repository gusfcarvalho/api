package effector

import (
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strings"

	"github.com/compliance-framework/api/pkg/agentconfig"
	"github.com/compliance-framework/api/pkg/effector/params"
	"github.com/compliance-framework/api/pkg/effector/targets"
	"github.com/compliance-framework/api/sdk/types"
)

// ValidationError is a 422 with errors by field path.
type ValidationError struct {
	Fields map[string]any
}

func (e *ValidationError) Error() string {
	parts := make([]string, 0, len(e.Fields))
	for _, k := range slices.Sorted(maps.Keys(e.Fields)) {
		parts = append(parts, fmt.Sprintf("%s: %v", k, e.Fields[k]))
	}
	return "invalid: " + strings.Join(parts, "; ")
}

type fieldErrors map[string]any

func (fe fieldErrors) add(field, format string, args ...any) {
	if _, ok := fe[field]; !ok {
		fe[field] = fmt.Sprintf(format, args...)
	}
}

func (fe fieldErrors) err() error {
	if len(fe) == 0 {
		return nil
	}
	return &ValidationError{Fields: fe}
}

// ValidateRegistration checks a registration body (wire-interface.md, the 422 row): effect
// labels, rule kinds, on-clear, unique action names, target patterns and their schemes, and
// value patterns. The base URL is checked separately.
func ValidateRegistration(reg types.EffectorRegistration) error {
	fe := fieldErrors{}
	names := map[string]bool{}
	for i, a := range reg.Actions {
		p := fmt.Sprintf("actions[%d]", i)
		switch {
		case !agentconfig.ActionNamePattern.MatchString(a.Name):
			fe.add(p+".name", "%q must match %s", a.Name, agentconfig.ActionNamePattern.String())
		case names[a.Name]:
			fe.add(p+".name", "duplicate action name %q", a.Name)
		}
		names[a.Name] = true
		if strings.TrimSpace(a.Plugin) == "" {
			fe.add(p+".plugin", "required")
		}
		if !agentconfig.EffectPattern.MatchString(a.Effect) {
			fe.add(p+".effect", "effect %q must be a lowercase slug matching %s", a.Effect, agentconfig.EffectPattern.String())
		}
		if len(a.RuleKinds) == 0 {
			fe.add(p+".rule-kinds", "at least one rule kind is required")
		}
		for _, k := range a.RuleKinds {
			if !slices.Contains(agentconfig.RuleKinds, k) {
				fe.add(p+".rule-kinds", "unknown rule kind %q (one of %s)", k, strings.Join(agentconfig.RuleKinds, ", "))
			}
		}
		if !slices.Contains(agentconfig.OnClearValues, a.OnClear) {
			fe.add(p+".on-clear", "%q must be one of %s", a.OnClear, strings.Join(agentconfig.OnClearValues, ", "))
		}
		schemes := map[string]bool{}
		for j, ts := range a.TargetSchemes {
			sp := fmt.Sprintf("%s.target-schemes[%d]", p, j)
			if !targets.ValidScheme(ts.Name) {
				fe.add(sp+".name", "invalid scheme %q", ts.Name)
			}
			schemes[ts.Name] = true
			if ts.ValuePattern != "" {
				if _, err := targets.CompileValuePattern(ts.ValuePattern); err != nil {
					fe.add(sp+".value-pattern", "%s", err.Error())
				}
			}
		}
		check := func(field string, patterns []string) {
			for k, raw := range patterns {
				pat, err := targets.ParsePattern(raw)
				if err != nil {
					fe.add(fmt.Sprintf("%s.%s[%d]", p, field, k), "%s", err.Error())
					continue
				}
				if !schemes[pat.Scheme] {
					fe.add(fmt.Sprintf("%s.%s[%d]", p, field, k), "scheme %q is not in target-schemes", pat.Scheme)
				}
			}
		}
		check("targets.include", a.Targets.Include)
		check("targets.exclude", a.Targets.Exclude)
		validateParams(p+".params", a.Params, fe)
	}
	return fe.err()
}

// validateParams checks an action's params: a schema inside the supported subset, defaults
// that match it, and locked paths it has ("*" always). Without a schema, defaults and locked
// paths other than "*" are rejected.
func validateParams(p string, ap *types.EffectorActionParams, fe fieldErrors) {
	if ap == nil {
		return
	}
	schema, err := params.Parse(ap.Schema)
	if err != nil {
		fe.add(p+".schema", "%s", err.Error())
		return
	}
	switch {
	case schema == nil && len(ap.Defaults) > 0:
		fe.add(p+".defaults", "defaults need a schema")
	case schema != nil:
		for _, e := range schema.Validate(ap.Defaults) {
			fe.add(joinPath(p+".defaults", e.Path), "%s", e.Message)
		}
	}
	for j, l := range ap.Locked {
		if l == params.LockAll {
			continue
		}
		if !schema.HasPath(l) {
			fe.add(fmt.Sprintf("%s.locked[%d]", p, j), "%q is not a parameter in the schema", l)
		}
	}
}

func joinPath(prefix, path string) string {
	if path == "" {
		return prefix
	}
	return prefix + "." + path
}

// validStatuses are the statuses an agent may report.
var validStatuses = []string{
	types.EffectStatusInProgress, types.EffectStatusWaiting, types.EffectStatusApplied,
	types.EffectStatusFailed, types.EffectStatusDismissed,
}

// ValidateStatusReport checks a status report: a known status, a positive generation, and
// https links.
func ValidateStatusReport(r types.EffectStatusReport) error {
	fe := fieldErrors{}
	if r.Generation < 1 {
		fe.add("generation", "must be at least 1")
	}
	if !slices.Contains(validStatuses, r.Status) {
		fe.add("status", "%q must be one of %s", r.Status, strings.Join(validStatuses, ", "))
	}
	for i, l := range r.Links {
		p := fmt.Sprintf("links[%d]", i)
		if strings.TrimSpace(l.Rel) == "" {
			fe.add(p+".rel", "required")
		}
		u, err := url.Parse(l.Href)
		if err != nil || u.Scheme != "https" || u.Host == "" {
			fe.add(p+".href", "must be an https URL")
		}
	}
	return fe.err()
}

// CheckBaseURL normalizes a base URL an admin sets, rejecting http unless allowInsecure.
func CheckBaseURL(raw string, allowInsecure bool) (string, error) {
	normalized, err := targets.NormalizeBaseURL(raw)
	if err != nil {
		return "", err
	}
	if !allowInsecure && !strings.HasPrefix(normalized, "https://") {
		return "", fmt.Errorf("%w %q: must be https (CCF_EFFECTOR_ALLOW_INSECURE_WEBHOOKS allows http)", targets.ErrInvalidBaseURL, raw)
	}
	return normalized, nil
}
