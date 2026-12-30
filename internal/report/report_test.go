package report_test

import (
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/jdishongh3/purpletrace/internal/metrics"
	"github.com/jdishongh3/purpletrace/internal/report"
	"github.com/jdishongh3/purpletrace/internal/robustness"
)

func TestRenderHTMLDynamicMetricsXSSAndUTF8Safety(t *testing.T) {
	score := metrics.ScorecardReport{
		RulesetID:          "custom-test",
		RulesLoaded:        2,
		MaliciousScenarios: 2,
		BenignScenarios:    10,
		TP:                 1,
		FN:                 1,
		FP:                 2,
		TN:                 8,
		Recall:             0.5,
		FPR:                0.2,
		Precision:          0.3333,
		F1Score:            0.4,
		TechniqueMatrix: []metrics.TechniqueCoverage{
			{
				ScenarioID:    "S1",
				Framework:     "ATLAS",
				Tactic:        "Exfiltration",
				TechniqueID:   "AML.T0051",
				TechniqueName: "Multibyte Technique Name — αβγδεζηθικλμνξοπρστυφχψω <script>alert(1)</script>",
				Severity:      "CRITICAL",
				Status:        "DETECTED",
				FiredRules:    []string{"R1"},
				MTTDSeconds:   5,
			},
			{
				ScenarioID:    "S2",
				Framework:     "ATT&CK",
				Tactic:        "Exfiltration",
				TechniqueID:   "T1048",
				TechniqueName: "DNS Exfil",
				Severity:      "CRITICAL",
				Status:        "BLIND_SPOT",
				FiredRules:    []string{},
				PriorityScore: 100,
			},
		},
		BlindSpots: []metrics.BlindSpotGap{
			{
				Framework:            "ATT&CK",
				Tactic:               "Exfiltration",
				TechniqueID:          "T1048",
				TechniqueName:        "DNS Exfil",
				Severity:             "CRITICAL",
				PriorityScore:        100,
				ScenarioID:           "S2",
				RecommendedRuleTitle: "Rule <img src=x onerror=alert(1)>",
				DetectionBlueprint:   "blueprint",
			},
		},
		KillChainResults: []metrics.KillChainResult{
			{
				ChainID:         "CHAIN-MISS",
				Name:            "Unintercepted Chain",
				Techniques:      []string{"AML.T0051", "T1048"},
				TotalEvents:     4,
				Intercepted:     false,
				FirstAlertEvent: 0,
				DefenseDepth:    0,
				FiredRuleIDs:    []string{},
			},
		},
		KillChainIntercepted: 0,
	}
	qa := robustness.QAReport{
		RulesetID:  "custom-test",
		TotalRules: 1,
	}

	out := report.RenderHTML(score, qa, math.NaN())
	if !utf8.ValidString(out) {
		t.Fatalf("rendered HTML contains invalid UTF-8 bytes after truncation")
	}
	if strings.Contains(out, "<script>alert(1)</script>") || strings.Contains(out, "<img src=x") {
		t.Fatalf("rendered HTML failed to escape untrusted input")
	}
	if strings.Contains(out, "NaN") {
		t.Fatalf("rendered HTML leaked NaN throughput")
	}
	if !strings.Contains(out, "2 technique emulations + 10 benign operational baselines + 1 cross-plane kill chains") {
		t.Fatalf("header subtitle did not reflect dynamic scenario counts")
	}
	if !strings.Contains(out, "20.0% FPR across 10 benign operational baselines") {
		t.Fatalf("SVG footer did not reflect actual FPR and benign scenario count")
	}
	if !strings.Contains(out, "0 Layers (UNINTERCEPTED)") {
		t.Fatalf("unintercepted kill chain was not rendered with unintercepted warning badge")
	}
	if !strings.Contains(out, "pill-crit") {
		t.Fatalf("CRITICAL blind spot did not render with pill-crit class")
	}
	if strings.Contains(out, "3x defense-in-depth rules per chain") {
		t.Fatalf("kill-chain KPI still contained hardcoded 3x string")
	}

	// Verify zero-blind-spot confirmation renders cleanly.
	score.BlindSpots = nil
	outZero := report.RenderHTML(score, qa, 100000)
	if !strings.Contains(outZero, "Zero blind spots detected") {
		t.Fatalf("expected zero-blind-spot confirmation message")
	}
}

func TestWriteHTMLAtomicAndSymlinkSafe(t *testing.T) {
	tmpDir := t.TempDir()

	// Empty path fails closed.
	if err := report.WriteHTML("   ", metrics.ScorecardReport{}, robustness.QAReport{}, 0); err == nil {
		t.Fatalf("expected empty outPath to fail")
	}

	// Create a sentinel target file and point a symlink at it.
	// Atomic WriteHTML must replace the symlink rather than overwrite the symlink target (CWE-59).
	victimPath := filepath.Join(tmpDir, "victim.txt")
	const sentinel = "DO_NOT_OVERWRITE"
	if err := os.WriteFile(victimPath, []byte(sentinel), 0o600); err != nil {
		t.Fatalf("write victim sentinel: %v", err)
	}
	outPath := filepath.Join(tmpDir, "report.html")
	if err := os.Symlink(victimPath, outPath); err != nil {
		t.Fatalf("create symlink: %v", err)
	}

	if err := report.WriteHTML(outPath, metrics.ScorecardReport{RulesetID: "atomic-test"}, robustness.QAReport{}, 500000); err != nil {
		t.Fatalf("WriteHTML failed: %v", err)
	}

	victimAfter, err := os.ReadFile(victimPath)
	if err != nil {
		t.Fatalf("read victim sentinel: %v", err)
	}
	if string(victimAfter) != sentinel {
		t.Fatalf("WriteHTML followed symlink and overwrote target: got %q", string(victimAfter))
	}

	outInfo, err := os.Lstat(outPath)
	if err != nil {
		t.Fatalf("lstat outPath: %v", err)
	}
	if outInfo.Mode()&os.ModeSymlink != 0 {
		t.Fatalf("expected outPath to be an atomically replaced regular file, not a symlink")
	}
	written, err := os.ReadFile(outPath)
	if err != nil || !strings.Contains(string(written), "<!DOCTYPE html>") {
		t.Fatalf("expected valid HTML in outPath, err=%v", err)
	}

	// Confirm zero leftover temp files in tmpDir.
	entries, err := os.ReadDir(tmpDir)
	if err != nil {
		t.Fatalf("readdir: %v", err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".purpletrace-report-") {
			t.Fatalf("leftover temp file found after WriteHTML: %s", entry.Name())
		}
	}
}
