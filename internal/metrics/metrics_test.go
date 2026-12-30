package metrics_test

import (
	"encoding/json"
	"math"
	"strings"
	"testing"

	"github.com/jdishongh3/purpletrace/internal/corpus"
	"github.com/jdishongh3/purpletrace/internal/engine"
	"github.com/jdishongh3/purpletrace/internal/metrics"
	"github.com/jdishongh3/purpletrace/internal/schema"
	"github.com/jdishongh3/purpletrace/rules"
)

func TestWilson95Bounds(t *testing.T) {
	ci := metrics.Wilson95(12, 14)
	if ci.Lower < 0.59 || ci.Lower > 0.61 {
		t.Fatalf("unexpected Wilson lower bound for 12/14: %+v", ci)
	}
	if ci.Upper < 0.95 || ci.Upper > 0.97 {
		t.Fatalf("unexpected Wilson upper bound for 12/14: %+v", ci)
	}

	zero := metrics.Wilson95(0, 60)
	if zero.Lower != 0.0 || zero.Upper <= 0.0 || zero.Upper > 0.07 {
		t.Fatalf("unexpected Wilson CI for 0/60: %+v", zero)
	}

	empty := metrics.Wilson95(0, 0)
	if empty.Lower != 0 || empty.Upper != 0 {
		t.Fatalf("expected zero CI for n=0, got %+v", empty)
	}
}

func TestBaselineScorecardAndBlindSpotDetection(t *testing.T) {
	rs, err := schema.LoadRulesetBytes(rules.DefaultRulesJSON)
	if err != nil {
		t.Fatalf("load rules: %v", err)
	}
	eng, err := engine.Compile(rs)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	rep := metrics.Evaluate(eng, corpus.BuildSyntheticCorpus(), corpus.BuildKillChainScenarios())

	if rep.TP != 12 || rep.FN != 2 || rep.FP != 0 || rep.TN != 60 {
		t.Fatalf("unexpected confusion matrix: TP=%d FN=%d FP=%d TN=%d", rep.TP, rep.FN, rep.FP, rep.TN)
	}
	if math.Abs(rep.Recall-12.0/14.0) > 0.001 {
		t.Fatalf("expected recall ~0.8571, got %.4f", rep.Recall)
	}
	if rep.FPR != 0.0 {
		t.Fatalf("expected 0.0 FPR, got %.4f", rep.FPR)
	}
	if len(rep.BlindSpots) != 2 {
		t.Fatalf("expected 2 intentional blind spots (AML.T0048, T1048), got %d", len(rep.BlindSpots))
	}
	if rep.KillChainIntercepted != 3 {
		t.Fatalf("expected all 3 cross-plane kill chains intercepted, got %d", rep.KillChainIntercepted)
	}
	for _, kc := range rep.KillChainResults {
		if kc.DefenseDepth != 3 {
			t.Fatalf("expected defense depth 3 for %s, got %d (%v)", kc.ChainID, kc.DefenseDepth, kc.FiredRuleIDs)
		}
	}
}

func TestWilson95ClampAndNaNSafety(t *testing.T) {
	for _, tc := range [][2]int{{-5, 10}, {15, 10}, {10, 10}, {0, 10}, {0, -3}} {
		ci := metrics.Wilson95(tc[0], tc[1])
		if math.IsNaN(ci.Lower) || math.IsNaN(ci.Upper) || ci.Lower < 0 || ci.Upper > 1 || ci.Lower > ci.Upper {
			t.Fatalf("invalid Wilson95(%d, %d): %+v", tc[0], tc[1], ci)
		}
		if _, err := json.Marshal(ci); err != nil {
			t.Fatalf("Wilson95(%d, %d) failed JSON marshal: %v", tc[0], tc[1], err)
		}
	}
}

func TestEvaluateJSONEmptyArraysAndCustomFramework(t *testing.T) {
	rs := schema.Ruleset{
		RulesetID: "custom-fw",
		Rules: []schema.DetectionRule{{
			ID:        "CUSTOM-1",
			Framework: "CUSTOM",
			Stages: []schema.CorrelationStage{{
				StageName: "s0",
				AllOf:     []schema.Predicate{{Field: "event_kind", Op: "eq_ci", Value: "custom_evt"}},
			}},
		}},
	}
	eng, err := engine.Compile(rs)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	scenarios := []schema.Scenario{
		{
			ID: "SC-1", Framework: "CUSTOM", TechniqueID: "C001", Severity: "HIGH", IsMalicious: true,
			Events: []schema.TelemetryEvent{{EventID: "e1", Timestamp: 10, EventKind: "custom_evt"}},
		},
	}
	chains := []schema.KillChainScenario{
		{
			ID: "KC-MISS", Name: "Unmatched Chain", Techniques: []string{"C999"},
			Events: []schema.TelemetryEvent{{EventID: "e2", Timestamp: 20, EventKind: "other_evt"}},
		},
	}

	rep := metrics.Evaluate(eng, scenarios, chains)
	raw, err := json.Marshal(rep)
	if err != nil {
		t.Fatalf("marshal scorecard: %v", err)
	}
	js := string(raw)
	if strings.Contains(js, `"blind_spots":null`) || strings.Contains(js, `"fired_rule_ids":null`) {
		t.Fatalf("expected empty arrays [] rather than null in JSON output: %s", js)
	}
	foundCustom := false
	for _, fw := range rep.FrameworkSummaries {
		if fw.Framework == "CUSTOM" && fw.TotalTechniques == 1 && fw.Detected == 1 {
			foundCustom = true
		}
	}
	if !foundCustom {
		t.Fatalf("expected CUSTOM framework summary, got %+v", rep.FrameworkSummaries)
	}
}

func TestEvaluateNilEngineAndCaseInsensitiveSeverity(t *testing.T) {
	nilRep := metrics.Evaluate(nil, nil, nil)
	if nilRep.RulesLoaded != 0 || nilRep.BlindSpots == nil || nilRep.KillChainResults == nil {
		t.Fatalf("unexpected nil-engine scorecard: %+v", nilRep)
	}

	rs := schema.Ruleset{
		RulesetID: "sev-test",
		Rules: []schema.DetectionRule{{
			ID: "ONLY-OTHER",
			Stages: []schema.CorrelationStage{{
				StageName: "s0",
				AllOf:     []schema.Predicate{{Field: "event_kind", Op: "eq_ci", Value: "never_matches"}},
			}},
		}},
	}
	eng, err := engine.Compile(rs)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	rep := metrics.Evaluate(eng, []schema.Scenario{
		{
			ID: "S-LOW", Framework: "ATT&CK", Tactic: "Impact", TechniqueID: "T0001", Severity: "low", IsMalicious: true,
			Events: []schema.TelemetryEvent{{EventID: "e1", Timestamp: 1, EventKind: "x"}},
		},
		{
			ID: "S-CRIT", Framework: "ATLAS", Tactic: "Exfiltration", TechniqueID: "AML.T9999", Severity: "critical", IsMalicious: true,
			Events: []schema.TelemetryEvent{{EventID: "e2", Timestamp: 2, EventKind: "y"}},
		},
	}, nil)
	if len(rep.BlindSpots) != 2 {
		t.Fatalf("expected 2 blind spots, got %d", len(rep.BlindSpots))
	}
	if rep.BlindSpots[0].TechniqueID != "AML.T9999" || rep.BlindSpots[0].PriorityScore != 100 {
		t.Fatalf("expected lowercase critical Exfiltration to score 100, got %+v", rep.BlindSpots[0])
	}
	if rep.BlindSpots[1].TechniqueID != "T0001" || rep.BlindSpots[1].PriorityScore != 30 {
		t.Fatalf("expected lowercase low Impact to score 30, got %+v", rep.BlindSpots[1])
	}
}
