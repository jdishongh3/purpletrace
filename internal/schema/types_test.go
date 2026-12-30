package schema_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jdishongh3/purpletrace/internal/schema"
)

func TestTelemetryEventCloneIsDeep(t *testing.T) {
	orig := schema.TelemetryEvent{
		EventID:   "ev-1",
		Timestamp: 1000,
		EventKind: "file_access",
		SessionID: "sess-1",
		Attributes: map[string]any{
			"tags":   []string{"a", "b"},
			"list":   []any{"x", map[string]any{"nested": "orig"}},
			"nested": map[string]any{"k": "v"},
		},
	}

	cp := orig.Clone()
	cp.Attributes["tags"].([]string)[0] = "mutated"
	cp.Attributes["nested"].(map[string]any)["k"] = "mutated"
	cp.Attributes["list"].([]any)[1].(map[string]any)["nested"] = "mutated"

	if orig.Attributes["tags"].([]string)[0] != "a" {
		t.Fatalf("Clone aliased []string attribute")
	}
	if orig.Attributes["nested"].(map[string]any)["k"] != "v" {
		t.Fatalf("Clone aliased nested map attribute")
	}
	if orig.Attributes["list"].([]any)[1].(map[string]any)["nested"] != "orig" {
		t.Fatalf("Clone aliased nested map inside []any attribute")
	}
}

func TestGroupKeyFallbackIsolationAndNilHandling(t *testing.T) {
	// Direct match uses raw entity ID.
	evDirect := schema.TelemetryEvent{SessionID: "s1", HostID: "id-shared"}
	if got := evDirect.GroupKey("host_id"); got != "id-shared" {
		t.Fatalf("expected direct host_id 'id-shared', got %q", got)
	}

	// Missing requested host_id falls back with namespace prefix so it cannot collide with real host_id "id-shared".
	evMissingHost := schema.TelemetryEvent{SessionID: "id-shared"}
	gotFallback := evMissingHost.GroupKey("host_id")
	if gotFallback == "id-shared" {
		t.Fatalf("fallback GroupKey collided with direct host_id namespace: %q", gotFallback)
	}
	if gotFallback != "fallback:session_id:id-shared" {
		t.Fatalf("unexpected fallback key: %q", gotFallback)
	}

	// Custom attribute with empty or nil value falls through rather than returning "" or "<nil>".
	evNilAttr := schema.TelemetryEvent{
		SessionID:  "s-fallback",
		Attributes: map[string]any{"tenant_id": nil, "empty_id": ""},
	}
	if got := evNilAttr.GroupKey("tenant_id"); got != "fallback:session_id:s-fallback" {
		t.Fatalf("expected nil custom group_by to fall back, got %q", got)
	}
	if got := evNilAttr.GroupKey("empty_id"); got != "fallback:session_id:s-fallback" {
		t.Fatalf("expected empty custom group_by to fall back, got %q", got)
	}

	// Empty group_by uses clean default entity precedence.
	if got := evNilAttr.GroupKey(""); got != "s-fallback" {
		t.Fatalf("expected empty group_by to resolve SessionID, got %q", got)
	}
}

func TestValidateRulesetRejectsInvalidStructures(t *testing.T) {
	validStage := schema.CorrelationStage{
		StageName: "s0",
		AllOf:     []schema.Predicate{{Field: "event_kind", Op: "eq_ci", Value: "test"}},
	}

	cases := []struct {
		name string
		rs   schema.Ruleset
	}{
		{
			name: "zero rules",
			rs:   schema.Ruleset{RulesetID: "empty"},
		},
		{
			name: "blank rule id",
			rs: schema.Ruleset{Rules: []schema.DetectionRule{
				{ID: "   ", Stages: []schema.CorrelationStage{validStage}},
			}},
		},
		{
			name: "duplicate rule id",
			rs: schema.Ruleset{Rules: []schema.DetectionRule{
				{ID: "R1", Stages: []schema.CorrelationStage{validStage}},
				{ID: "R1", Stages: []schema.CorrelationStage{validStage}},
			}},
		},
		{
			name: "negative window seconds",
			rs: schema.Ruleset{Rules: []schema.DetectionRule{
				{ID: "R1", WindowSeconds: -1, Stages: []schema.CorrelationStage{validStage}},
			}},
		},
		{
			name: "empty stages",
			rs: schema.Ruleset{Rules: []schema.DetectionRule{
				{ID: "R1", Stages: nil},
			}},
		},
		{
			name: "stage with zero predicates",
			rs: schema.Ruleset{Rules: []schema.DetectionRule{
				{ID: "R1", Stages: []schema.CorrelationStage{{StageName: "empty"}}},
			}},
		},
		{
			name: "predicate with empty field",
			rs: schema.Ruleset{Rules: []schema.DetectionRule{
				{ID: "R1", Stages: []schema.CorrelationStage{
					{StageName: "bad", AllOf: []schema.Predicate{{Field: " ", Op: "eq", Value: "x"}}},
				}},
			}},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := schema.ValidateRuleset(tc.rs); err == nil {
				t.Fatalf("expected validation error for %s, got nil", tc.name)
			}
		})
	}
}

func TestLoadRulesetStrictJSONPrecisionAndFileBounds(t *testing.T) {
	// Exact 64-bit integer threshold beyond float64 precision (2^54 + 1) preserved via json.Number.
	validJSON := `{
		"ruleset_id": "strict-num",
		"rules": [{
			"id": "R-BIG",
			"stages": [{
				"stage_name": "s0",
				"all_of": [
					{"field": "event_kind", "op": "eq_ci", "value": "evt"},
					{"field": "big_id", "op": "eq", "value": 18014398509481985}
				]
			}]
		}]
	}`
	rs, err := schema.LoadRulesetBytes([]byte(validJSON))
	if err != nil {
		t.Fatalf("load valid JSON: %v", err)
	}
	num, ok := rs.Rules[0].Stages[0].AllOf[1].Value.(json.Number)
	if !ok || num.String() != "18014398509481985" {
		t.Fatalf("expected exact json.Number 18014398509481985, got %T (%v)", rs.Rules[0].Stages[0].AllOf[1].Value, rs.Rules[0].Stages[0].AllOf[1].Value)
	}

	// Trailing garbage after valid JSON object must be rejected.
	if _, err := schema.LoadRulesetBytes([]byte(validJSON + ` {"extra": 1}`)); err == nil {
		t.Fatalf("expected trailing JSON tokens to be rejected")
	}

	// Oversized payload (> 16 MiB) must be rejected.
	oversized := []byte(strings.Repeat(" ", (16<<20)+1))
	if _, err := schema.LoadRulesetBytes(oversized); err == nil {
		t.Fatalf("expected oversized payload to be rejected")
	}

	// LoadRulesetFile valid & missing paths.
	tmpDir := t.TempDir()
	goodFile := filepath.Join(tmpDir, "rules.json")
	if err := os.WriteFile(goodFile, []byte(validJSON), 0o600); err != nil {
		t.Fatalf("write fixture: %v", err)
	}
	loaded, err := schema.LoadRulesetFile(goodFile)
	if err != nil || loaded.RulesetID != "strict-num" {
		t.Fatalf("LoadRulesetFile failed: err=%v rs=%+v", err, loaded)
	}
	if _, err := schema.LoadRulesetFile(filepath.Join(tmpDir, "nonexistent.json")); err == nil {
		t.Fatalf("expected missing file error")
	}

	// Scenario.Clone and GetField coverage.
	sc := schema.Scenario{
		ID: "S1",
		Events: []schema.TelemetryEvent{{
			EventID: "e1", Timestamp: 42, EventKind: "k", SessionID: "s", HostID: "h", PrincipalID: "p",
			Attributes: map[string]any{"nested": map[string]any{"a": 1}},
		}},
	}
	scCopy := sc.Clone()
	scCopy.Events[0].Attributes["nested"].(map[string]any)["a"] = 99
	if sc.Events[0].Attributes["nested"].(map[string]any)["a"] != 1 {
		t.Fatalf("Scenario.Clone did not deep-copy nested attribute")
	}
	for _, field := range []string{"event_id", "timestamp", "event_kind", "session_id", "host_id", "principal_id", "nested"} {
		if _, ok := sc.Events[0].GetField(field); !ok {
			t.Fatalf("expected GetField(%q) to succeed", field)
		}
	}
}
