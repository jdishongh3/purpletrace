package engine_test

import (
	"testing"

	"github.com/jdishongh3/purpletrace/internal/engine"
	"github.com/jdishongh3/purpletrace/internal/schema"
	"github.com/jdishongh3/purpletrace/rules"
)

func TestDefaultRulesetCompilesCleanly(t *testing.T) {
	rs, err := schema.LoadRulesetBytes(rules.DefaultRulesJSON)
	if err != nil {
		t.Fatalf("load default ruleset: %v", err)
	}
	if len(rs.Rules) != 12 {
		t.Fatalf("expected 12 rules, got %d", len(rs.Rules))
	}
	eng, err := engine.Compile(rs)
	if err != nil {
		t.Fatalf("compile default ruleset: %v", err)
	}
	if eng.Ruleset().RulesetID == "" {
		t.Fatalf("expected non-empty ruleset_id")
	}
}

func TestMultiStageSlidingWindowAndExpiry(t *testing.T) {
	rs := schema.Ruleset{
		RulesetID: "test-window",
		Rules: []schema.DetectionRule{
			{
				ID:            "TEST-MULTI-1",
				Name:          "Two-Stage Taint -> Egress",
				Framework:     "ATLAS",
				Tactic:        "Exfiltration",
				TechniqueID:   "AML.T0051",
				Severity:      "CRITICAL",
				GroupBy:       "session_id",
				WindowSeconds: 60,
				Stages: []schema.CorrelationStage{
					{
						StageName: "s0",
						AllOf: []schema.Predicate{
							{Field: "event_kind", Op: "eq_ci", Value: "agent_context_read"},
							{Field: "trust_tier", Op: "eq_ci", Value: "untrusted"},
						},
					},
					{
						StageName: "s1",
						AllOf: []schema.Predicate{
							{Field: "event_kind", Op: "eq_ci", Value: "outbound_egress"},
							{Field: "destination_class", Op: "eq_ci", Value: "external"},
						},
					},
				},
			},
		},
	}

	eng, err := engine.Compile(rs)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	// 1. Within window (delta = 45s <= 60s) -> must fire with MTTD = 45.
	within := []schema.TelemetryEvent{
		{EventID: "e1", Timestamp: 1000, EventKind: "agent_context_read", SessionID: "sA", Attributes: map[string]any{"trust_tier": "UNTRUSTED"}},
		{EventID: "e2", Timestamp: 1045, EventKind: "OUTBOUND_EGRESS", SessionID: "sA", Attributes: map[string]any{"destination_class": "External"}},
	}
	alerts := eng.EvaluateStream(within)
	if len(alerts) != 1 {
		t.Fatalf("expected 1 alert within window, got %d", len(alerts))
	}
	if alerts[0].MTTDSeconds != 45 {
		t.Fatalf("expected MTTD=45, got %d", alerts[0].MTTDSeconds)
	}
	if len(alerts[0].MatchedEventIDs) != 2 || alerts[0].MatchedEventIDs[0] != "e1" || alerts[0].MatchedEventIDs[1] != "e2" {
		t.Fatalf("unexpected matched event chain: %v", alerts[0].MatchedEventIDs)
	}

	// 2. Expired window (delta = 61s > 60s) -> must NOT fire.
	expired := []schema.TelemetryEvent{
		{EventID: "e1", Timestamp: 1000, EventKind: "agent_context_read", SessionID: "sA", Attributes: map[string]any{"trust_tier": "untrusted"}},
		{EventID: "e2", Timestamp: 1061, EventKind: "outbound_egress", SessionID: "sA", Attributes: map[string]any{"destination_class": "external"}},
	}
	if got := eng.EvaluateStream(expired); len(got) != 0 {
		t.Fatalf("expected 0 alerts after window expiry, got %d", len(got))
	}

	// 3. Cross-entity isolation (session sA stage 0 + session sB stage 1) -> must NOT fire.
	crossSession := []schema.TelemetryEvent{
		{EventID: "e1", Timestamp: 1000, EventKind: "agent_context_read", SessionID: "sA", Attributes: map[string]any{"trust_tier": "untrusted"}},
		{EventID: "e2", Timestamp: 1010, EventKind: "outbound_egress", SessionID: "sB", Attributes: map[string]any{"destination_class": "external"}},
	}
	if got := eng.EvaluateStream(crossSession); len(got) != 0 {
		t.Fatalf("expected 0 alerts across distinct sessions, got %d", len(got))
	}
}

func TestNumericSetAndRegexOperators(t *testing.T) {
	rs := schema.Ruleset{
		RulesetID: "test-ops",
		Rules: []schema.DetectionRule{
			{
				ID:          "TEST-OPS-1",
				Name:        "Operator Suite",
				Framework:   "ATT&CK",
				Tactic:      "Defense Evasion",
				TechniqueID: "T1055",
				Severity:    "HIGH",
				GroupBy:     "host_id",
				Stages: []schema.CorrelationStage{
					{
						StageName: "check",
						AllOf: []schema.Predicate{
							{Field: "syscall_name", Op: "in_ci", Value: []any{"ptrace", "bpf"}},
							{Field: "score", Op: "gte", Value: 0.75},
							{Field: "host_id", Op: "regex", Value: `^prod-node-[0-9]+$`},
						},
					},
				},
			},
		},
	}

	eng, err := engine.Compile(rs)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	alerts := eng.EvaluateStream([]schema.TelemetryEvent{
		{EventID: "ok1", Timestamp: 500, EventKind: "syscall_audit", HostID: "prod-node-42", Attributes: map[string]any{"syscall_name": "PTRACE", "score": 0.91}},
		{EventID: "no1", Timestamp: 505, EventKind: "syscall_audit", HostID: "dev-box-1", Attributes: map[string]any{"syscall_name": "ptrace", "score": 0.91}},
		{EventID: "no2", Timestamp: 510, EventKind: "syscall_audit", HostID: "prod-node-42", Attributes: map[string]any{"syscall_name": "ptrace", "score": 0.40}},
	})
	if len(alerts) != 1 || alerts[0].MatchedEventIDs[0] != "ok1" {
		t.Fatalf("expected only ok1 to trigger, got %+v", alerts)
	}
}
