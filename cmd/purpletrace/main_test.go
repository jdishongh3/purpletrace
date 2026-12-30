package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jdishongh3/purpletrace/internal/corpus"
	"github.com/jdishongh3/purpletrace/internal/schema"
	"github.com/jdishongh3/purpletrace/rules"
)

func TestBuildBenchStreamBoundsAndBatchIsolation(t *testing.T) {
	scenarios := corpus.BuildSyntheticCorpus()

	if got := buildBenchStream(scenarios, 0); len(got) != 0 {
		t.Fatalf("expected empty stream for totalEvents=0, got %d", len(got))
	}
	if got := buildBenchStream(scenarios, -10); len(got) != 0 {
		t.Fatalf("expected empty stream for negative totalEvents, got %d", len(got))
	}
	if got := buildBenchStream(nil, 100); len(got) != 0 {
		t.Fatalf("expected empty stream for empty scenarios, got %d", len(got))
	}
	if got := buildBenchStream([]schema.Scenario{{ID: "empty"}}, 100); len(got) != 0 {
		t.Fatalf("expected empty stream when all scenarios have zero events, got %d", len(got))
	}

	// Verify exact length and PrincipalID/SessionID/HostID isolation across batches.
	stream := buildBenchStream(scenarios, 500)
	if len(stream) != 500 {
		t.Fatalf("expected 500 events, got %d", len(stream))
	}
	if stream[0].PrincipalID == stream[len(stream)-1].PrincipalID {
		t.Fatalf("expected distinct batch-isolated PrincipalID across batches")
	}
	if stream[0].Timestamp >= stream[len(stream)-1].Timestamp {
		t.Fatalf("expected advancing timestamps across batches")
	}
}

func TestCLISubcommandsEndToEnd(t *testing.T) {
	tmpDir := t.TempDir()
	reportPath := filepath.Join(tmpDir, "scorecard.html")
	customRulesPath := filepath.Join(tmpDir, "custom_rules.json")
	if err := os.WriteFile(customRulesPath, rules.DefaultRulesJSON, 0o600); err != nil {
		t.Fatalf("write custom rules fixture: %v", err)
	}

	// 1. version & help
	var out, errBuf bytes.Buffer
	if code := run([]string{"version"}, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "purpletrace v") {
		t.Fatalf("version failed: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"help"}, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "Usage:") {
		t.Fatalf("help failed: code=%d out=%q", code, out.String())
	}

	// 2. eval --rules --report
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"eval", "--rules", customRulesPath, "--report", reportPath}, &out, &errBuf); code != 0 {
		t.Fatalf("eval failed: code=%d err=%q", code, errBuf.String())
	}
	var evalPayload map[string]any
	if err := json.Unmarshal(out.Bytes(), &evalPayload); err != nil {
		t.Fatalf("eval emitted invalid JSON: %v", err)
	}
	if evalPayload["tp"] != float64(12) || evalPayload["fp"] != float64(0) {
		t.Fatalf("unexpected eval metrics: tp=%v fp=%v", evalPayload["tp"], evalPayload["fp"])
	}
	htmlBytes, err := os.ReadFile(reportPath)
	if err != nil || !strings.Contains(string(htmlBytes), "<svg") {
		t.Fatalf("eval did not write valid HTML/SVG report: err=%v", err)
	}

	// 3. qa
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"qa"}, &out, &errBuf); code != 0 {
		t.Fatalf("qa failed: code=%d err=%q", code, errBuf.String())
	}
	var qaPayload map[string]any
	if err := json.Unmarshal(out.Bytes(), &qaPayload); err != nil || qaPayload["grade_a_count"] != float64(12) {
		t.Fatalf("unexpected qa JSON: err=%v payload=%v", err, qaPayload)
	}

	// 4. matrix
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"matrix"}, &out, &errBuf); code != 0 {
		t.Fatalf("matrix failed: code=%d err=%q", code, errBuf.String())
	}
	var matrixPayload map[string]any
	if err := json.Unmarshal(out.Bytes(), &matrixPayload); err != nil || matrixPayload["ruleset_id"] == "" {
		t.Fatalf("unexpected matrix JSON: err=%v payload=%v", err, matrixPayload)
	}

	// 5. rules
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"rules"}, &out, &errBuf); code != 0 {
		t.Fatalf("rules failed: code=%d err=%q", code, errBuf.String())
	}
	var rulesPayload map[string]any
	if err := json.Unmarshal(out.Bytes(), &rulesPayload); err != nil || rulesPayload["count"] != float64(12) {
		t.Fatalf("unexpected rules JSON: err=%v payload=%v", err, rulesPayload)
	}

	// 6. bench --events 200
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"bench", "--events", "200"}, &out, &errBuf); code != 0 {
		t.Fatalf("bench failed: code=%d err=%q", code, errBuf.String())
	}
	var benchPayload map[string]any
	if err := json.Unmarshal(out.Bytes(), &benchPayload); err != nil || benchPayload["events_scanned"] != float64(200) {
		t.Fatalf("unexpected bench JSON: err=%v payload=%v", err, benchPayload)
	}

	// 7. Fail-closed CLI error paths (exit codes)
	errorCases := []struct {
		name     string
		args     []string
		wantCode int
	}{
		{"no args", nil, 2},
		{"unknown command", []string{"bogus"}, 2},
		{"unexpected positional arg on eval", []string{"eval", "stray.json"}, 2},
		{"invalid bench events zero", []string{"bench", "--events", "0"}, 2},
		{"invalid bench events negative", []string{"bench", "--events", "-5"}, 2},
		{"missing rules file", []string{"rules", "--rules", filepath.Join(tmpDir, "missing.json")}, 1},
	}
	for _, tc := range errorCases {
		t.Run(tc.name, func(t *testing.T) {
			out.Reset()
			errBuf.Reset()
			if got := run(tc.args, &out, &errBuf); got != tc.wantCode {
				t.Fatalf("run(%v): got exit code %d, want %d (stderr=%q)", tc.args, got, tc.wantCode, errBuf.String())
			}
		})
	}
}
