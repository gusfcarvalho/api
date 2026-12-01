package params

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// slackSchema is the kind of schema a notify plugin declares: an enum layout, a template per
// transition under `on`, toggles, integers and a multi-select.
const slackSchema = `{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "additionalProperties": false,
  "properties": {
    "layout": {"type": "string", "enum": ["short", "detailed"], "default": "detailed", "title": "Layout"},
    "mention": {"type": "boolean", "default": false},
    "max-subjects": {"type": "integer", "minimum": 1, "maximum": 50, "default": 10},
    "fields": {"type": "array", "items": {"type": "string", "enum": ["status", "labels", "url"]}, "default": ["status"]},
    "title": {"type": "string", "maxLength": 20},
    "on": {
      "type": "object",
      "properties": {
        "activated": {
          "type": "object",
          "properties": {
            "text": {
              "type": "string", "format": "template", "default": "Failing: {{.Subject.Title}}",
              "x-ccf-variables": [{"name": ".Subject.Title", "description": "The subject's title"}]
            },
            "post": {"type": "boolean", "default": true}
          }
        },
        "repeated": {
          "type": "object",
          "properties": {"text": {"type": "string", "format": "template"}}
        }
      }
    }
  }
}`

func TestValidateSchemaAccepts(t *testing.T) {
	cases := map[string]string{
		"slack":          slackSchema,
		"empty":          ``,
		"null":           `null`,
		"bare object":    `{"type": "object"}`,
		"three levels":   `{"type":"object","properties":{"a":{"type":"object","properties":{"b":{"type":"object","properties":{"c":{"type":"object","properties":{"x":{"type":"string"}}}}}}}}}`,
		"integer range":  `{"type":"object","properties":{"n":{"type":"integer","minimum":-5,"maximum":5,"default":0}}}`,
		"maxLength 0":    `{"type":"object","properties":{"s":{"type":"string","maxLength":0}}}`,
		"object default": `{"type":"object","properties":{"o":{"type":"object","properties":{"a":{"type":"string"}},"default":{"a":"x"}}}}`,
	}
	for name, schema := range cases {
		t.Run(name, func(t *testing.T) {
			assert.NoError(t, ValidateSchema([]byte(schema)))
		})
	}
}

func TestValidateSchemaRejects(t *testing.T) {
	cases := []struct {
		name   string
		schema string
		path   string
		want   string
	}{
		{"not json", `{`, "", "not valid JSON"},
		{"not an object", `[]`, "", "must be a JSON object"},
		{"root not object", `{"type":"string"}`, "", `root must have type "object"`},
		{"ref", `{"type":"object","properties":{"a":{"$ref":"#/defs/x"}}}`, "a", `"type" is required`},
		{"ref with type", `{"type":"object","properties":{"a":{"type":"string","$ref":"#/defs/x"}}}`, "a", `keyword "$ref" isn't supported`},
		{"oneOf", `{"type":"object","oneOf":[]}`, "", `keyword "oneOf"`},
		{"pattern", `{"type":"object","properties":{"s":{"type":"string","pattern":"^a"}}}`, "s", `keyword "pattern"`},
		{"format other", `{"type":"object","properties":{"s":{"type":"string","format":"email"}}}`, "s", `"format" can only be "template"`},
		{"type list", `{"type":"object","properties":{"s":{"type":["string","null"]}}}`, "s", "single string"},
		{"number type", `{"type":"object","properties":{"n":{"type":"number"}}}`, "n", `type "number" isn't supported`},
		{"null type", `{"type":"object","properties":{"n":{"type":"null"}}}`, "n", `type "null"`},
		{"additionalProperties true", `{"type":"object","additionalProperties":true}`, "", "additionalProperties"},
		{"required", `{"type":"object","required":["a"]}`, "", `keyword "required"`},
		{"$schema nested", `{"type":"object","properties":{"a":{"type":"string","$schema":"x"}}}`, "a", `keyword "$schema"`},
		{"too deep", `{"type":"object","properties":{"a":{"type":"object","properties":{"b":{"type":"object","properties":{"c":{"type":"object","properties":{"d":{"type":"object"}}}}}}}}}`, "a.b.c.d", "nest at most 3"},
		{"enum on integer", `{"type":"object","properties":{"n":{"type":"integer","enum":[1,2]}}}`, "n", `keyword "enum" isn't supported for type integer`},
		{"enum not strings", `{"type":"object","properties":{"s":{"type":"string","enum":[1]}}}`, "s", "non-empty array of strings"},
		{"enum empty", `{"type":"object","properties":{"s":{"type":"string","enum":[]}}}`, "s", "non-empty array"},
		{"enum duplicate", `{"type":"object","properties":{"s":{"type":"string","enum":["a","a"]}}}`, "s", "twice"},
		{"maxLength negative", `{"type":"object","properties":{"s":{"type":"string","maxLength":-1}}}`, "s", "non-negative integer"},
		{"maxLength float", `{"type":"object","properties":{"s":{"type":"string","maxLength":1.5}}}`, "s", "non-negative integer"},
		{"minimum float", `{"type":"object","properties":{"n":{"type":"integer","minimum":0.5}}}`, "n", `"minimum" must be an integer`},
		{"min > max", `{"type":"object","properties":{"n":{"type":"integer","minimum":5,"maximum":1}}}`, "n", "greater than"},
		{"array without items", `{"type":"object","properties":{"a":{"type":"array"}}}`, "a", `needs "items"`},
		{"array of integers", `{"type":"object","properties":{"a":{"type":"array","items":{"type":"integer"}}}}`, "a[]", "type string"},
		{"array items no enum", `{"type":"object","properties":{"a":{"type":"array","items":{"type":"string"}}}}`, "a[]", "need an enum"},
		{"array items maxLength", `{"type":"object","properties":{"a":{"type":"array","items":{"type":"string","enum":["x"],"maxLength":3}}}}`, "a[]", `keyword "maxLength"`},
		{"array uniqueItems", `{"type":"object","properties":{"a":{"type":"array","uniqueItems":true,"items":{"type":"string","enum":["x"]}}}}`, "a", `keyword "uniqueItems"`},
		{"variables without template", `{"type":"object","properties":{"s":{"type":"string","x-ccf-variables":[]}}}`, "s", "only allowed on a field with format"},
		{"variables malformed", `{"type":"object","properties":{"s":{"type":"string","format":"template","x-ccf-variables":[{"description":"x"}]}}}`, "s", "name must be a non-empty string"},
		{"variables extra key", `{"type":"object","properties":{"s":{"type":"string","format":"template","x-ccf-variables":[{"name":"a","type":"x"}]}}}`, "s", `key "type"`},
		{"default wrong type", `{"type":"object","properties":{"b":{"type":"boolean","default":"yes"}}}`, "b", `"default" doesn't match`},
		{"default not in enum", `{"type":"object","properties":{"s":{"type":"string","enum":["a"],"default":"b"}}}`, "s", `"default" doesn't match`},
		{"default too long", `{"type":"object","properties":{"s":{"type":"string","maxLength":2,"default":"abc"}}}`, "s", `"default" doesn't match`},
		{"default out of range", `{"type":"object","properties":{"n":{"type":"integer","maximum":3,"default":4}}}`, "n", `"default" doesn't match`},
		{"title not string", `{"type":"object","properties":{"s":{"type":"string","title":3}}}`, "s", `"title" must be a string`},
		{"dotted name", `{"type":"object","properties":{"a.b":{"type":"string"}}}`, "a.b", "property name"},
		{"star name", `{"type":"object","properties":{"*":{"type":"string"}}}`, "*", "property name"},
		{"property not object", `{"type":"object","properties":{"a":"string"}}`, "a", "must be a schema object"},
		{"properties not object", `{"type":"object","properties":[]}`, "", `"properties" must be an object`},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateSchema([]byte(tt.schema))
			require.Error(t, err)
			assert.True(t, errors.Is(err, ErrInvalidSchema))
			var se *SchemaError
			require.True(t, errors.As(err, &se))
			assert.Equal(t, tt.path, se.Path)
			assert.Contains(t, se.Message, tt.want)
		})
	}
}

func decode(t *testing.T, s string) map[string]any {
	t.Helper()
	var m map[string]any
	require.NoError(t, json.Unmarshal([]byte(s), &m))
	return m
}

func TestValidate(t *testing.T) {
	long := make([]byte, DefaultMaxLength+1)
	for i := range long {
		long[i] = 'a'
	}
	cases := []struct {
		name   string
		params string
		want   []FieldError
	}{
		{"empty", `{}`, nil},
		{"valid", `{"layout":"short","mention":true,"max-subjects":5,"fields":["url","labels"],"on":{"activated":{"text":"hi","post":false}}}`, nil},
		{"integer as float", `{"max-subjects":5.0}`, nil},
		{"unknown top", `{"colour":"red"}`, []FieldError{{"colour", "unknown parameter"}}},
		{"unknown nested", `{"on":{"cleared":{"text":"x"}}}`, []FieldError{{"on.cleared", "unknown parameter"}}},
		{"enum", `{"layout":"long"}`, []FieldError{{"layout", `"long" is not one of short, detailed`}}},
		{"string type", `{"layout":1}`, []FieldError{{"layout", "must be a string"}}},
		{"null", `{"layout":null}`, []FieldError{{"layout", "must be a string"}}},
		{"boolean type", `{"mention":"yes"}`, []FieldError{{"mention", "must be a boolean"}}},
		{"integer type", `{"max-subjects":1.5}`, []FieldError{{"max-subjects", "must be an integer"}}},
		{"integer min", `{"max-subjects":0}`, []FieldError{{"max-subjects", "must be at least 1"}}},
		{"integer max", `{"max-subjects":51}`, []FieldError{{"max-subjects", "must be at most 50"}}},
		{"maxLength", `{"title":"012345678901234567890"}`, []FieldError{{"title", "is 21 characters long, at most 20 allowed"}}},
		{"maxLength runes", `{"title":"ééééééééééééééééééé"}`, nil},
		{"default maxLength", `{"on":{"activated":{"text":"` + string(long) + `"}}}`, []FieldError{{"on.activated.text", "is 4097 characters long, at most 4096 allowed"}}},
		{"array type", `{"fields":"url"}`, []FieldError{{"fields", "must be an array of strings"}}},
		{"array item enum", `{"fields":["url","owner"]}`, []FieldError{{"fields[1]", `"owner" is not one of status, labels, url`}}},
		{"object type", `{"on":"x"}`, []FieldError{{"on", "must be an object"}}},
		{"several sorted", `{"z":1,"layout":"x","a":2}`, []FieldError{{"a", "unknown parameter"}, {"layout", `"x" is not one of short, detailed`}, {"z", "unknown parameter"}}},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, Validate([]byte(slackSchema), decode(t, tt.params)))
		})
	}
}

func TestValidateWithoutSchema(t *testing.T) {
	assert.Empty(t, Validate(nil, nil))
	assert.Empty(t, Validate(nil, map[string]any{}))
	assert.Equal(t, []FieldError{{"layout", "unknown parameter: the action declares no parameters"}}, Validate([]byte("null"), map[string]any{"layout": "short"}))
}

func TestValidateInvalidSchema(t *testing.T) {
	errs := Validate([]byte(`{"type":"string"}`), map[string]any{})
	require.Len(t, errs, 1)
	assert.Equal(t, "", errs[0].Path)
	assert.Contains(t, errs[0].Message, "invalid parameter schema")
}

func TestValidateGoTypes(t *testing.T) {
	s, err := Parse([]byte(slackSchema))
	require.NoError(t, err)
	assert.Empty(t, s.Validate(map[string]any{"max-subjects": 3, "fields": []string{"url"}, "mention": true}))
	assert.Equal(t, []FieldError{{"fields[0]", `"x" is not one of status, labels, url`}}, s.Validate(map[string]any{"fields": []string{"x"}}))
}

func TestCheckLocked(t *testing.T) {
	params := decode(t, `{"layout":"short","on":{"activated":{"text":"x"}}}`)
	cases := []struct {
		name   string
		locked []string
		params map[string]any
		want   []FieldError
	}{
		{"none", nil, params, nil},
		{"unset field", []string{"mention"}, params, nil},
		{"top level", []string{"layout"}, params, []FieldError{{"layout", "locked by the operator"}}},
		{"nested", []string{"on.activated.text"}, params, []FieldError{{"on.activated.text", "locked by the operator"}}},
		{"nested sibling unset", []string{"on.repeated.text"}, params, nil},
		{"parent locked", []string{"on"}, params, []FieldError{{"on", "locked by the operator"}}},
		{"all", []string{"*"}, params, []FieldError{{"layout", "locked by the operator"}, {"on", "locked by the operator"}}},
		{"all, empty params", []string{"*"}, map[string]any{}, nil},
		{"dedup", []string{"layout", "layout", "*"}, params, []FieldError{{"layout", "locked by the operator"}, {"on", "locked by the operator"}}},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, CheckLocked(tt.locked, tt.params))
		})
	}
}

func TestCheckLockedPaths(t *testing.T) {
	assert.Empty(t, CheckLockedPaths([]byte(slackSchema), []string{"*", "layout", "on", "on.activated.text"}))
	assert.Equal(t, []FieldError{{"colour", "no such parameter in the schema"}, {"on.cleared.text", "no such parameter in the schema"}, {"layout.x", "no such parameter in the schema"}},
		CheckLockedPaths([]byte(slackSchema), []string{"colour", "on.cleared.text", "layout.x"}))
	assert.Equal(t, []FieldError{{"layout", "no such parameter in the schema"}}, CheckLockedPaths(nil, []string{"*", "layout"}))
}

func TestDefaults(t *testing.T) {
	got, err := Defaults([]byte(slackSchema))
	require.NoError(t, err)
	assert.Equal(t, decode(t, `{
		"layout": "detailed", "mention": false, "max-subjects": 10, "fields": ["status"],
		"on": {"activated": {"text": "Failing: {{.Subject.Title}}", "post": true}}
	}`), got)

	none, err := Defaults(nil)
	require.NoError(t, err)
	assert.Empty(t, none)

	objDefault, err := Defaults([]byte(`{"type":"object","properties":{"o":{"type":"object","properties":{"a":{"type":"string","default":"x"},"b":{"type":"string","default":"y"}},"default":{"b":"z"}}}}`))
	require.NoError(t, err)
	assert.Equal(t, map[string]any{"o": map[string]any{"a": "x", "b": "z"}}, objDefault, "an object's default is merged over its fields' defaults")

	_, err = Defaults([]byte(`{"type":"string"}`))
	assert.Error(t, err)
}

func TestMerge(t *testing.T) {
	schemaDefaults := decode(t, `{"layout":"detailed","mention":false,"on":{"activated":{"text":"schema","post":true}}}`)
	operator := decode(t, `{"layout":"short","on":{"activated":{"text":"operator"}}}`)
	cases := []struct {
		name   string
		rule   string
		locked []string
		want   string
	}{
		{"defaults only", `{}`, nil, `{"layout":"short","mention":false,"on":{"activated":{"text":"operator","post":true}}}`},
		{"rule wins", `{"layout":"detailed","mention":true}`, nil, `{"layout":"detailed","mention":true,"on":{"activated":{"text":"operator","post":true}}}`},
		{"nested merge", `{"on":{"activated":{"post":false},"repeated":{"text":"again"}}}`, nil, `{"layout":"short","mention":false,"on":{"activated":{"text":"operator","post":false},"repeated":{"text":"again"}}}`},
		{"locked resets to operator", `{"layout":"detailed","mention":true}`, []string{"layout"}, `{"layout":"short","mention":true,"on":{"activated":{"text":"operator","post":true}}}`},
		{"locked resets to schema", `{"mention":true}`, []string{"mention"}, `{"layout":"short","mention":false,"on":{"activated":{"text":"operator","post":true}}}`},
		{"locked nested", `{"on":{"activated":{"text":"rule","post":false}}}`, []string{"on.activated.text"}, `{"layout":"short","mention":false,"on":{"activated":{"text":"operator","post":false}}}`},
		{"locked unset removed", `{"on":{"repeated":{"text":"rule"}}}`, []string{"on.repeated.text"}, `{"layout":"short","mention":false,"on":{"activated":{"text":"operator","post":true},"repeated":{}}}`},
		{"locked all", `{"layout":"detailed","extra":1}`, []string{"*"}, `{"layout":"short","mention":false,"on":{"activated":{"text":"operator","post":true}}}`},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			rule := decode(t, tt.rule)
			assert.Equal(t, decode(t, tt.want), Merge(schemaDefaults, operator, rule, tt.locked))
		})
	}
	// Inputs are untouched.
	assert.Equal(t, decode(t, `{"layout":"detailed","mention":false,"on":{"activated":{"text":"schema","post":true}}}`), schemaDefaults)
	assert.Equal(t, decode(t, `{"layout":"short","on":{"activated":{"text":"operator"}}}`), operator)
	assert.Equal(t, map[string]any{}, Merge(nil, nil, nil, nil))
}

func TestLookupAndHasPath(t *testing.T) {
	s, err := Parse([]byte(slackSchema))
	require.NoError(t, err)
	assert.True(t, s.HasPath("on.activated.text"))
	assert.Equal(t, FormatTemplate, s.Lookup("on.activated.text").Format)
	assert.Equal(t, []Variable{{Name: ".Subject.Title", Description: "The subject's title"}}, s.Lookup("on.activated.text").Variables)
	assert.False(t, s.HasPath(""))
	assert.False(t, s.HasPath("layout.x"))
	var nilSchema *Schema
	assert.False(t, nilSchema.HasPath("layout"))
}
