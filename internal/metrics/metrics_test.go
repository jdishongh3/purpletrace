package metrics_test

import (
	"math"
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
