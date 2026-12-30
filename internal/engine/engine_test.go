package engine_test

import (
	"encoding/json"
	"fmt"
	"math"
	"sync"
	"testing"

	"github.com/jdishongh3/purpletrace/internal/corpus"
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

func TestCompileValidationRejectsMalformedRulesAndIsImmutable(t *testing.T) {
	validStage := schema.CorrelationStage{
		StageName: "s0",
		AllOf:     []schema.Predicate{{Field: "event_kind", Op: "eq_ci", Value: "test"}},
	}

	invalidCases := []struct {
		name string
		rs   schema.Ruleset
	}{
		{
			name: "empty stages (formerly panicked in EvaluateStream)",
			rs: schema.Ruleset{Rules: []schema.DetectionRule{
				{ID: "NO-STAGES", Stages: nil},
			}},
		},
		{
			name: "negative window",
			rs: schema.Ruleset{Rules: []schema.DetectionRule{
				{ID: "NEG-WIN", WindowSeconds: -10, Stages: []schema.CorrelationStage{validStage}},
			}},
		},
		{
			name: "non-string contains_ci",
			rs: schema.Ruleset{Rules: []schema.DetectionRule{
				{ID: "BAD-CONTAINS", Stages: []schema.CorrelationStage{
					{StageName: "s0", AllOf: []schema.Predicate{{Field: "event_kind", Op: "contains_ci", Value: 123}}},
				}},
			}},
		},
		{
			name: "non-string prefix_ci",
			rs: schema.Ruleset{Rules: []schema.DetectionRule{
				{ID: "BAD-PREFIX", Stages: []schema.CorrelationStage{
					{StageName: "s0", AllOf: []schema.Predicate{{Field: "event_kind", Op: "prefix_ci", Value: true}}},
				}},
			}},
		},
		{
			name: "NaN numeric bound",
			rs: schema.Ruleset{Rules: []schema.DetectionRule{
				{ID: "NAN-GT", Stages: []schema.CorrelationStage{
					{StageName: "s0", AllOf: []schema.Predicate{{Field: "score", Op: "gt", Value: math.NaN()}}},
				}},
			}},
		},
		{
			name: "Inf numeric bound",
			rs: schema.Ruleset{Rules: []schema.DetectionRule{
				{ID: "INF-LT", Stages: []schema.CorrelationStage{
					{StageName: "s0", AllOf: []schema.Predicate{{Field: "score", Op: "lt", Value: math.Inf(1)}}},
				}},
			}},
		},
		{
			name: "non-string item in in_ci",
			rs: schema.Ruleset{Rules: []schema.DetectionRule{
				{ID: "BAD-IN", Stages: []schema.CorrelationStage{
					{StageName: "s0", AllOf: []schema.Predicate{{Field: "x", Op: "in_ci", Value: []any{"ok", nil}}}},
				}},
			}},
		},
	}

	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := engine.Compile(tc.rs); err == nil {
				t.Fatalf("expected compile error for %s, got nil", tc.name)
			}
		})
	}

	// Verify defensive cloning prevents external mutation of compiled engine state.
	rs := schema.Ruleset{
		RulesetID: "immutable-rs",
		Rules: []schema.DetectionRule{
			{ID: "IMM-1", Stages: []schema.CorrelationStage{validStage}},
		},
	}
	eng, err := engine.Compile(rs)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	rs.Rules[0].ID = "MUTATED-INPUT"
	gotRS := eng.Ruleset()
	if gotRS.Rules[0].ID != "IMM-1" {
		t.Fatalf("engine ruleset mutated via input slice: got %q", gotRS.Rules[0].ID)
	}
	gotRS.Rules[0].ID = "MUTATED-OUTPUT"
	if eng.Ruleset().Rules[0].ID != "IMM-1" {
		t.Fatalf("engine ruleset mutated via Ruleset() return value: got %q", eng.Ruleset().Rules[0].ID)
	}
}

func TestPredicateTypeSafetyAndNormalization(t *testing.T) {
	largeInt := int64(1<<54 + 1)
	largeSet := []string{"s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7", "s8", "target_tool"}

	rs := schema.Ruleset{
		RulesetID: "type-safety",
		Rules: []schema.DetectionRule{
			{
				ID: "BOOL-EQ-CI",
				Stages: []schema.CorrelationStage{{
					StageName: "s0",
					AllOf: []schema.Predicate{
						{Field: "event_kind", Op: "eq_ci", Value: "check"},
						{Field: "flag", Op: "eq_ci", Value: false},
					},
				}},
			},
			{
				ID: "NUM-EQ-EXACT",
				Stages: []schema.CorrelationStage{{
					StageName: "s0",
					AllOf: []schema.Predicate{
						{Field: "event_kind", Op: "eq_ci", Value: "bigint"},
						{Field: "big", Op: "eq", Value: largeInt},
					},
				}},
			},
			{
				ID: "NIL-EQ",
				Stages: []schema.CorrelationStage{{
					StageName: "s0",
					AllOf: []schema.Predicate{
						{Field: "event_kind", Op: "eq_ci", Value: "nullcheck"},
						{Field: "val", Op: "eq", Value: nil},
					},
				}},
			},
			{
				ID: "STRING-OPS",
				Stages: []schema.CorrelationStage{{
					StageName: "s0",
					AllOf: []schema.Predicate{
						{Field: "event_kind", Op: "eq_ci", Value: "strops"},
						{Field: "path", Op: "prefix_ci", Value: "/etc/"},
						{Field: "path", Op: "contains_ci", Value: "SECRET"},
						{Field: "tool", Op: "in_ci", Value: largeSet},
					},
					AnyOf: []schema.Predicate{
						{Field: "count", Op: "gte", Value: json.Number("10")},
						{Field: "timestamp", Op: "gt", Value: int64(5000)},
					},
				}},
			},
		},
	}

	eng, err := engine.Compile(rs)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	// Empty string and "false" string must NOT match bool false via eq_ci or fmt.Sprint coercion.
	if got := eng.EvaluateStream([]schema.TelemetryEvent{
		{EventID: "bad1", Timestamp: 1, EventKind: "check", Attributes: map[string]any{"flag": ""}},
		{EventID: "bad2", Timestamp: 2, EventKind: "check", Attributes: map[string]any{"flag": "false"}},
		{EventID: "ok1", Timestamp: 3, EventKind: "check", Attributes: map[string]any{"flag": false}},
	}); len(got) != 1 || got[0].MatchedEventIDs[0] != "ok1" {
		t.Fatalf("bool eq_ci type-safety failed: %+v", got)
	}

	// 64-bit integer precision: 1<<54 != 1<<54+1, and string "18014398509481985" != int64.
	if got := eng.EvaluateStream([]schema.TelemetryEvent{
		{EventID: "off1", Timestamp: 1, EventKind: "bigint", Attributes: map[string]any{"big": int64(1 << 54)}},
		{EventID: "str1", Timestamp: 2, EventKind: "bigint", Attributes: map[string]any{"big": fmt.Sprint(largeInt)}},
		{EventID: "exact", Timestamp: 3, EventKind: "bigint", Attributes: map[string]any{"big": largeInt}},
	}); len(got) != 1 || got[0].MatchedEventIDs[0] != "exact" {
		t.Fatalf("64-bit integer exact equality failed: %+v", got)
	}

	// "<nil>" string must NOT equal nil.
	if got := eng.EvaluateStream([]schema.TelemetryEvent{
		{EventID: "spoof", Timestamp: 1, EventKind: "nullcheck", Attributes: map[string]any{"val": "<nil>"}},
		{EventID: "realnil", Timestamp: 2, EventKind: "nullcheck", Attributes: map[string]any{"val": nil}},
	}); len(got) != 1 || got[0].MatchedEventIDs[0] != "realnil" {
		t.Fatalf("nil equality type-safety failed: %+v", got)
	}

	// prefix_ci, contains_ci, large in_ci (>8 items), json.Number, and canonical timestamp field.
	if got := eng.EvaluateStream([]schema.TelemetryEvent{
		{EventID: "s1", Timestamp: 100, EventKind: "STROPS", Attributes: map[string]any{"path": "/ETC/app/secrets.json", "tool": "TARGET_TOOL", "count": json.Number("12")}},
		{EventID: "s2", Timestamp: 6000, EventKind: "strops", Attributes: map[string]any{"path": "/etc/secret", "tool": "S8", "count": 1}},
		{EventID: "miss", Timestamp: 100, EventKind: "strops", Attributes: map[string]any{"path": "/etc/secret", "tool": "target_tool", "count": 2}},
	}); len(got) != 2 || got[0].MatchedEventIDs[0] != "s1" || got[1].MatchedEventIDs[0] != "s2" {
		t.Fatalf("string/anyOf/timestamp predicates failed: %+v", got)
	}
}

func TestMultiStageFloodingDoesNotEvictAdvancedChains(t *testing.T) {
	rs, err := schema.LoadRulesetBytes(rules.DefaultRulesJSON)
	if err != nil {
		t.Fatalf("load rules: %v", err)
	}
	eng, err := engine.Compile(rs)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	// Trigger stage 0 and stage 1 of PT-ATLAS-001 (3-stage rule), then flood 64 stage-0 events
	// before delivering stage 2. Advanced stage-2 chain must NOT be evicted.
	stream := make([]schema.TelemetryEvent, 0, 70)
	stream = append(stream,
		schema.TelemetryEvent{
			EventID: "s0-real", Timestamp: 1000, EventKind: "agent_context_read",
			SessionID: "sess-flood", Attributes: map[string]any{"trust_tier": "untrusted"},
		},
		schema.TelemetryEvent{
			EventID: "s1-real", Timestamp: 1005, EventKind: "secret_store_read",
			SessionID: "sess-flood",
		},
	)
	for i := 0; i < 64; i++ {
		stream = append(stream, schema.TelemetryEvent{
			EventID: fmt.Sprintf("flood-%d", i), Timestamp: 1010 + int64(i), EventKind: "agent_context_read",
			SessionID: "sess-flood", Attributes: map[string]any{"trust_tier": "untrusted"},
		})
	}
	stream = append(stream, schema.TelemetryEvent{
		EventID: "s2-real", Timestamp: 1100, EventKind: "outbound_egress",
		SessionID: "sess-flood", Attributes: map[string]any{"destination_class": "external"},
	})

	alerts := eng.EvaluateStream(stream)
	if len(alerts) != 1 || alerts[0].RuleID != "PT-ATLAS-001" {
		t.Fatalf("expected PT-ATLAS-001 to survive stage-0 flooding, got %+v", alerts)
	}
	if len(alerts[0].MatchedEventIDs) != 3 || alerts[0].MatchedEventIDs[0] != "s0-real" || alerts[0].MatchedEventIDs[1] != "s1-real" || alerts[0].MatchedEventIDs[2] != "s2-real" {
		t.Fatalf("unexpected causal chain after flooding: %v", alerts[0].MatchedEventIDs)
	}
}

func TestMultiStageCausalOrderAndTimestampOverflow(t *testing.T) {
	rs := schema.Ruleset{
		RulesetID: "causal-overflow",
		Rules: []schema.DetectionRule{
			{
				ID:            "CAUSAL-3",
				GroupBy:       "session_id",
				WindowSeconds: 60,
				Stages: []schema.CorrelationStage{
					{StageName: "s0", AllOf: []schema.Predicate{{Field: "event_kind", Op: "eq_ci", Value: "k0"}}},
					{StageName: "s1", AllOf: []schema.Predicate{{Field: "event_kind", Op: "eq_ci", Value: "k1"}}},
					{StageName: "s2", AllOf: []schema.Predicate{{Field: "event_kind", Op: "eq_ci", Value: "k2"}}},
				},
			},
		},
	}
	eng, err := engine.Compile(rs)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	// Stage 2 timestamp (1015) precedes Stage 1 timestamp (1020): must NOT advance out of causal order.
	outOfOrder := []schema.TelemetryEvent{
		{EventID: "e0", Timestamp: 1000, EventKind: "k0", SessionID: "s1"},
		{EventID: "e1", Timestamp: 1020, EventKind: "k1", SessionID: "s1"},
		{EventID: "e2", Timestamp: 1015, EventKind: "k2", SessionID: "s1"},
	}
	if got := eng.EvaluateStream(outOfOrder); len(got) != 0 {
		t.Fatalf("expected 0 alerts on causal stage timestamp inversion, got %+v", got)
	}

	// Extreme timestamp span (MinInt64 -> 0) must NOT wrap signed int64 subtraction to bypass window expiry.
	overflowStream := []schema.TelemetryEvent{
		{EventID: "e0", Timestamp: math.MinInt64, EventKind: "k0", SessionID: "s2"},
		{EventID: "e1", Timestamp: 0, EventKind: "k1", SessionID: "s2"},
		{EventID: "e2", Timestamp: 1, EventKind: "k2", SessionID: "s2"},
	}
	if got := eng.EvaluateStream(overflowStream); len(got) != 0 {
		t.Fatalf("expected 0 alerts on int64 overflow timestamp span, got %+v", got)
	}
}

func TestMultiStageWatermarkSweepAndDeterministicWildcardOrder(t *testing.T) {
	// Combine a wildcard rule (no fixed event_kind) with a fixed event_kind rule
	// to verify deterministic rule-index alert order and multi-entity watermark sweeping.
	rs := schema.Ruleset{
		RulesetID: "sweep-order",
		Rules: []schema.DetectionRule{
			{
				ID: "WILD-0",
				Stages: []schema.CorrelationStage{{
					StageName: "any_untrusted",
					AllOf:     []schema.Predicate{{Field: "trust_tier", Op: "eq_ci", Value: "untrusted"}},
				}},
			},
			{
				ID:            "FIXED-1",
				GroupBy:       "session_id",
				WindowSeconds: 10,
				Stages: []schema.CorrelationStage{
					{StageName: "s0", AllOf: []schema.Predicate{{Field: "event_kind", Op: "eq_ci", Value: "agent_context_read"}}},
					{StageName: "s1", AllOf: []schema.Predicate{{Field: "event_kind", Op: "eq_ci", Value: "outbound_egress"}}},
				},
			},
			{
				ID: "FIXED-2",
				Stages: []schema.CorrelationStage{{
					StageName: "egress",
					AllOf:     []schema.Predicate{{Field: "event_kind", Op: "eq_ci", Value: "outbound_egress"}},
				}},
			},
		},
	}
	eng, err := engine.Compile(rs)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	// Generate 600 stale sessions to exercise periodic watermark sweeping, then trigger final chain.
	events := make([]schema.TelemetryEvent, 0, 602)
	for i := 0; i < 600; i++ {
		events = append(events, schema.TelemetryEvent{
			EventID:   fmt.Sprintf("stale-%d", i),
			Timestamp: int64(i * 20),
			EventKind: "agent_context_read",
			SessionID: fmt.Sprintf("sess-%d", i),
		})
	}
	events = append(events,
		schema.TelemetryEvent{
			EventID: "live-0", Timestamp: 20000, EventKind: "agent_context_read",
			SessionID: "sess-live", Attributes: map[string]any{"trust_tier": "untrusted"},
		},
		schema.TelemetryEvent{
			EventID: "live-1", Timestamp: 20005, EventKind: "outbound_egress",
			SessionID: "sess-live", Attributes: map[string]any{"trust_tier": "untrusted"},
		},
	)

	alerts := eng.EvaluateStream(events)
	// live-0 fires WILD-0; live-1 fires WILD-0, FIXED-1, FIXED-2 in strict rule-index order.
	if len(alerts) != 4 {
		t.Fatalf("expected 4 alerts, got %d: %+v", len(alerts), alerts)
	}
	wantOrder := []string{"WILD-0", "WILD-0", "FIXED-1", "FIXED-2"}
	for i, want := range wantOrder {
		if alerts[i].RuleID != want {
			t.Fatalf("alert[%d]: expected rule %q, got %q", i, want, alerts[i].RuleID)
		}
	}
}

func TestEngineConcurrentEvaluateStream(t *testing.T) {
	rs, err := schema.LoadRulesetBytes(rules.DefaultRulesJSON)
	if err != nil {
		t.Fatalf("load rules: %v", err)
	}
	eng, err := engine.Compile(rs)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	scenarios := corpus.BuildSyntheticCorpus()
	var stream []schema.TelemetryEvent
	for _, sc := range scenarios {
		stream = append(stream, sc.Events...)
	}
	expected := len(eng.EvaluateStream(stream))

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for iter := 0; iter < 10; iter++ {
				got := len(eng.EvaluateStream(stream))
				if got != expected {
					t.Errorf("concurrent alert mismatch: got %d, want %d", got, expected)
				}
			}
		}()
	}
	wg.Wait()
}

func BenchmarkEvaluateStream(b *testing.B) {
	rs, err := schema.LoadRulesetBytes(rules.DefaultRulesJSON)
	if err != nil {
		b.Fatalf("load rules: %v", err)
	}
	eng, err := engine.Compile(rs)
	if err != nil {
		b.Fatalf("compile: %v", err)
	}
	scenarios := corpus.BuildSyntheticCorpus()
	var template []schema.TelemetryEvent
	for _, sc := range scenarios {
		template = append(template, sc.Events...)
	}
	stream := make([]schema.TelemetryEvent, 0, 50000)
	for batch := 0; len(stream) < 50000; batch++ {
		offset := int64(batch) * 10000
		for _, ev := range template {
			if len(stream) >= 50000 {
				break
			}
			cp := ev.Clone()
			cp.Timestamp += offset
			cp.SessionID = fmt.Sprintf("%s-b%d", ev.SessionID, batch)
			cp.HostID = fmt.Sprintf("%s-b%d", ev.HostID, batch)
			cp.PrincipalID = fmt.Sprintf("%s-b%d", ev.PrincipalID, batch)
			stream = append(stream, cp)
		}
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = eng.EvaluateStream(stream)
	}
}

func TestFiveStageSpillChainAndUnicodeAndCanonicalFields(t *testing.T) {
	// 5-stage rule exercises partialChain extraIDs spill beyond inlineIDCap=3,
	// plus entityState single -> multi -> single -> delete transitions.
	rs := schema.Ruleset{
		RulesetID: "five-stage-and-unicode",
		Rules: []schema.DetectionRule{
			{
				ID:            "FIVE-STAGE",
				GroupBy:       "session_id",
				WindowSeconds: 100,
				Stages: []schema.CorrelationStage{
					{StageName: "s0", AllOf: []schema.Predicate{{Field: "event_kind", Op: "eq_ci", Value: "step0"}}},
					{StageName: "s1", AllOf: []schema.Predicate{{Field: "event_kind", Op: "eq_ci", Value: "step1"}}},
					{StageName: "s2", AllOf: []schema.Predicate{{Field: "event_kind", Op: "eq_ci", Value: "step2"}}},
					{StageName: "s3", AllOf: []schema.Predicate{{Field: "event_kind", Op: "eq_ci", Value: "step3"}}},
					{StageName: "s4", AllOf: []schema.Predicate{{Field: "event_kind", Op: "eq_ci", Value: "step4"}}},
				},
			},
			{
				ID: "UNICODE-AND-LONG-KIND",
				Stages: []schema.CorrelationStage{{
					StageName: "u0",
					AllOf: []schema.Predicate{
						{Field: "event_kind", Op: "eq_ci", Value: "k"},
						{Field: "principal_id", Op: "prefix_ci", Value: "über_"},
						{Field: "event_id", Op: "contains_ci", Value: "ÄBC"},
						{Field: "session_id", Op: "eq_ci", Value: "sess-u"},
						{Field: "timestamp", Op: "gte", Value: int64(100)},
						{Field: "timestamp", Op: "lte", Value: int64(200)},
						{Field: "timestamp", Op: "neq", Value: int64(150)},
					},
				}},
			},
			{
				ID: "LONG-EVENT-KIND",
				Stages: []schema.CorrelationStage{{
					StageName: "l0",
					AllOf: []schema.Predicate{
						{Field: "event_kind", Op: "eq_ci", Value: "this_is_a_very_long_event_kind_name_exceeding_sixty_four_ascii_bytes_total"},
						{Field: "u64", Op: "eq", Value: uint64(math.MaxUint64)},
					},
				}},
			},
		},
	}

	eng, err := engine.Compile(rs)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	// Open two overlapping 5-stage chains (forcing single -> multi promotion), then complete both.
	alerts := eng.EvaluateStream([]schema.TelemetryEvent{
		{EventID: "e0a", Timestamp: 10, EventKind: "step0", SessionID: "s5"},
		{EventID: "e0b", Timestamp: 15, EventKind: "step0", SessionID: "s5"},
		{EventID: "e1", Timestamp: 20, EventKind: "step1", SessionID: "s5"},
		{EventID: "e2", Timestamp: 30, EventKind: "step2", SessionID: "s5"},
		{EventID: "e3", Timestamp: 40, EventKind: "step3", SessionID: "s5"},
		{EventID: "e4", Timestamp: 50, EventKind: "step4", SessionID: "s5"},
	})
	if len(alerts) != 1 || alerts[0].RuleID != "FIVE-STAGE" {
		t.Fatalf("expected 1 FIVE-STAGE alert, got %+v", alerts)
	}
	wantIDs := []string{"e0a", "e1", "e2", "e3", "e4"}
	if len(alerts[0].MatchedEventIDs) != len(wantIDs) {
		t.Fatalf("expected 5 matched IDs, got %v", alerts[0].MatchedEventIDs)
	}
	for i, w := range wantIDs {
		if alerts[0].MatchedEventIDs[i] != w {
			t.Fatalf("matchedID[%d]: got %q, want %q", i, alerts[0].MatchedEventIDs[i], w)
		}
	}

	// Unicode Kelvin sign U+212A lowercases to "k"; German umlauts in prefix_ci / contains_ci;
	// plus >64 byte event_kind and exact uint64 MaxUint64 equality.
	sc := schema.Scenario{
		ID: "SC-UNICODE",
		Events: []schema.TelemetryEvent{
			{
				EventID: "id-äbc-1", Timestamp: 120, EventKind: "\u212a",
				SessionID: "SESS-U", PrincipalID: "ÜBER_admin",
			},
			{
				EventID: "long-1", Timestamp: 130,
				EventKind:  "THIS_IS_A_VERY_LONG_EVENT_KIND_NAME_EXCEEDING_SIXTY_FOUR_ASCII_BYTES_TOTAL",
				Attributes: map[string]any{"u64": uint64(math.MaxUint64)},
			},
		},
	}
	uAlerts := eng.EvaluateScenario(sc)
	if len(uAlerts) != 2 || uAlerts[0].RuleID != "UNICODE-AND-LONG-KIND" || uAlerts[1].RuleID != "LONG-EVENT-KIND" {
		t.Fatalf("unicode / long event_kind / uint64 check failed: %+v", uAlerts)
	}
}
