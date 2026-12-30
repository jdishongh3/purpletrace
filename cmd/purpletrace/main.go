package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"time"

	"github.com/jdishongh3/purpletrace/internal/corpus"
	"github.com/jdishongh3/purpletrace/internal/engine"
	"github.com/jdishongh3/purpletrace/internal/metrics"
	"github.com/jdishongh3/purpletrace/internal/report"
	"github.com/jdishongh3/purpletrace/internal/robustness"
	"github.com/jdishongh3/purpletrace/internal/schema"
	"github.com/jdishongh3/purpletrace/rules"
)

const version = "1.0.0"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) < 1 {
		usage(stdout)
		return 2
	}

	switch args[0] {
	case "eval":
		return runEval(args[1:], stdout, stderr)
	case "qa":
		return runQA(args[1:], stdout, stderr)
	case "matrix":
		return runMatrix(args[1:], stdout, stderr)
	case "bench":
		return runBench(args[1:], stdout, stderr)
	case "rules":
		return runRules(args[1:], stdout, stderr)
	case "version", "--version", "-v":
		fmt.Fprintf(stdout, "purpletrace v%s (zero-dependency Go Purple-Team ATT&CK x ATLAS Correlation & QA Engine)\n", version)
		return 0
	case "help", "--help", "-h":
		usage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "unknown command %q\n\n", args[0])
		usage(stdout)
		return 2
	}
}

func usage(w io.Writer) {
	fmt.Fprint(w, `purpletrace — Zero-Dependency Purple-Team MITRE ATT&CK × ATLAS Detection Coverage & QA Engine

Usage:
  purpletrace eval   [--rules path.json] [--report out.html]   Evaluate ruleset on synthetic corpus & export HTML/SVG scorecard
  purpletrace qa     [--rules path.json]                       Run 5-perturbation Rule Robustness QA (Grades A–F)
  purpletrace matrix [--rules path.json]                       Print ATT&CK × ATLAS coverage matrix & prioritized blind spots
  purpletrace bench  [--rules path.json] [--events 50000]      Benchmark compiled stateful correlation throughput (events/sec)
  purpletrace rules  [--rules path.json]                       List loaded defensive detection rules
  purpletrace version                                          Show binary version
`)
}

func parseFlagsNoPositional(fs *flag.FlagSet, args []string, stderr io.Writer) error {
	fs.SetOutput(stderr)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected positional arguments: %v", fs.Args())
	}
	return nil
}

func loadRuleset(path string) (schema.Ruleset, error) {
	if path == "" {
		return schema.LoadRulesetBytes(rules.DefaultRulesJSON)
	}
	return schema.LoadRulesetFile(path)
}

func runEval(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("eval", flag.ContinueOnError)
	rulesPath := fs.String("rules", "", "Optional path to custom JSON ruleset (defaults to embedded ATT&CK x ATLAS v1)")
	reportPath := fs.String("report", "", "Optional output path for self-contained HTML/SVG executive report")
	if err := parseFlagsNoPositional(fs, args, stderr); err != nil {
		fmt.Fprintf(stderr, "flag error: %v\n", err)
		return 2
	}

	rs, err := loadRuleset(*rulesPath)
	if err != nil {
		fmt.Fprintf(stderr, "error loading ruleset: %v\n", err)
		return 1
	}
	eng, err := engine.Compile(rs)
	if err != nil {
		fmt.Fprintf(stderr, "compile error: %v\n", err)
		return 1
	}

	scenarios := corpus.BuildSyntheticCorpus()
	killChains := corpus.BuildKillChainScenarios()
	score := metrics.Evaluate(eng, scenarios, killChains)

	if *reportPath != "" {
		qaRep, err := robustness.RunQA(rs, scenarios)
		if err != nil {
			fmt.Fprintf(stderr, "qa error: %v\n", err)
			return 1
		}
		evPerSec := measureThroughput(eng, scenarios, 25000)
		if err := report.WriteHTML(*reportPath, score, qaRep, evPerSec); err != nil {
			fmt.Fprintf(stderr, "write report error: %v\n", err)
			return 1
		}
		fmt.Fprintf(stderr, "Wrote HTML/SVG Purple-Team scorecard report to %s\n", *reportPath)
	}

	return writeJSON(stdout, stderr, score)
}

func runQA(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("qa", flag.ContinueOnError)
	rulesPath := fs.String("rules", "", "Optional path to custom JSON ruleset")
	if err := parseFlagsNoPositional(fs, args, stderr); err != nil {
		fmt.Fprintf(stderr, "flag error: %v\n", err)
		return 2
	}

	rs, err := loadRuleset(*rulesPath)
	if err != nil {
		fmt.Fprintf(stderr, "error loading ruleset: %v\n", err)
		return 1
	}
	qaRep, err := robustness.RunQA(rs, corpus.BuildSyntheticCorpus())
	if err != nil {
		fmt.Fprintf(stderr, "qa error: %v\n", err)
		return 1
	}
	return writeJSON(stdout, stderr, qaRep)
}

func runMatrix(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("matrix", flag.ContinueOnError)
	rulesPath := fs.String("rules", "", "Optional path to custom JSON ruleset")
	if err := parseFlagsNoPositional(fs, args, stderr); err != nil {
		fmt.Fprintf(stderr, "flag error: %v\n", err)
		return 2
	}

	rs, err := loadRuleset(*rulesPath)
	if err != nil {
		fmt.Fprintf(stderr, "error loading ruleset: %v\n", err)
		return 1
	}
	eng, err := engine.Compile(rs)
	if err != nil {
		fmt.Fprintf(stderr, "compile error: %v\n", err)
		return 1
	}
	score := metrics.Evaluate(eng, corpus.BuildSyntheticCorpus(), corpus.BuildKillChainScenarios())
	out := struct {
		RulesetID          string                      `json:"ruleset_id"`
		FrameworkSummaries []metrics.FrameworkSummary  `json:"framework_summaries"`
		TechniqueMatrix    []metrics.TechniqueCoverage `json:"technique_matrix"`
		BlindSpots         []metrics.BlindSpotGap      `json:"blind_spots"`
	}{
		RulesetID:          score.RulesetID,
		FrameworkSummaries: score.FrameworkSummaries,
		TechniqueMatrix:    score.TechniqueMatrix,
		BlindSpots:         score.BlindSpots,
	}
	return writeJSON(stdout, stderr, out)
}

func runBench(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("bench", flag.ContinueOnError)
	rulesPath := fs.String("rules", "", "Optional path to custom JSON ruleset")
	eventCount := fs.Int("events", 50000, "Total synthetic telemetry events to correlate")
	if err := parseFlagsNoPositional(fs, args, stderr); err != nil {
		fmt.Fprintf(stderr, "flag error: %v\n", err)
		return 2
	}

	if *eventCount <= 0 {
		fmt.Fprintf(stderr, "invalid --events value %d: must be greater than 0\n", *eventCount)
		return 2
	}

	rs, err := loadRuleset(*rulesPath)
	if err != nil {
		fmt.Fprintf(stderr, "error loading ruleset: %v\n", err)
		return 1
	}
	eng, err := engine.Compile(rs)
	if err != nil {
		fmt.Fprintf(stderr, "compile error: %v\n", err)
		return 1
	}
	scenarios := corpus.BuildSyntheticCorpus()
	stream := buildBenchStream(scenarios, *eventCount)
	if len(stream) == 0 {
		fmt.Fprintln(stderr, "benchmark corpus contains zero events")
		return 1
	}

	// Warmup
	_ = eng.EvaluateStream(stream[:minInt(2000, len(stream))])

	start := time.Now()
	alerts := eng.EvaluateStream(stream)
	elapsed := time.Since(start)
	elapsedSec := elapsed.Seconds()
	elapsedUS := float64(elapsed.Nanoseconds()) / 1000.0
	var evPerSec float64
	if elapsedSec > 0 {
		evPerSec = float64(len(stream)) / elapsedSec
	}
	usPerEvent := elapsedUS / float64(len(stream))

	out := struct {
		RulesetID      string  `json:"ruleset_id"`
		RulesCompiled  int     `json:"rules_compiled"`
		EventsScanned  int     `json:"events_scanned"`
		AlertsEmitted  int     `json:"alerts_emitted"`
		ElapsedMS      float64 `json:"elapsed_ms"`
		EventsPerSec   float64 `json:"events_per_sec"`
		MicrosPerEvent float64 `json:"micros_per_event"`
	}{
		RulesetID:      rs.RulesetID,
		RulesCompiled:  len(rs.Rules),
		EventsScanned:  len(stream),
		AlertsEmitted:  len(alerts),
		ElapsedMS:      math.Round(elapsedUS/10.0) / 100.0,
		EventsPerSec:   math.Round(evPerSec),
		MicrosPerEvent: math.Round(usPerEvent*1000.0) / 1000.0,
	}
	return writeJSON(stdout, stderr, out)
}

func runRules(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("rules", flag.ContinueOnError)
	rulesPath := fs.String("rules", "", "Optional path to custom JSON ruleset")
	if err := parseFlagsNoPositional(fs, args, stderr); err != nil {
		fmt.Fprintf(stderr, "flag error: %v\n", err)
		return 2
	}

	rs, err := loadRuleset(*rulesPath)
	if err != nil {
		fmt.Fprintf(stderr, "error loading ruleset: %v\n", err)
		return 1
	}
	type ruleBrief struct {
		ID            string `json:"id"`
		Framework     string `json:"framework"`
		Tactic        string `json:"tactic"`
		TechniqueID   string `json:"technique_id"`
		Severity      string `json:"severity"`
		Stages        int    `json:"stages"`
		WindowSeconds int64  `json:"window_seconds"`
		Name          string `json:"name"`
	}
	briefs := make([]ruleBrief, 0, len(rs.Rules))
	for _, r := range rs.Rules {
		briefs = append(briefs, ruleBrief{
			ID:            r.ID,
			Framework:     r.Framework,
			Tactic:        r.Tactic,
			TechniqueID:   r.TechniqueID,
			Severity:      r.Severity,
			Stages:        len(r.Stages),
			WindowSeconds: r.WindowSeconds,
			Name:          r.Name,
		})
	}
	return writeJSON(stdout, stderr, struct {
		RulesetID string      `json:"ruleset_id"`
		Count     int         `json:"count"`
		Rules     []ruleBrief `json:"rules"`
	}{
		RulesetID: rs.RulesetID,
		Count:     len(briefs),
		Rules:     briefs,
	})
}

func measureThroughput(eng *engine.Engine, scenarios []schema.Scenario, totalEvents int) float64 {
	stream := buildBenchStream(scenarios, totalEvents)
	if len(stream) == 0 {
		return 0
	}
	start := time.Now()
	_ = eng.EvaluateStream(stream)
	elapsed := time.Since(start)
	if elapsed <= 0 {
		return 0
	}
	return float64(len(stream)) / elapsed.Seconds()
}

func buildBenchStream(scenarios []schema.Scenario, totalEvents int) []schema.TelemetryEvent {
	if totalEvents <= 0 {
		return nil
	}
	var template []schema.TelemetryEvent
	for _, sc := range scenarios {
		template = append(template, sc.Events...)
	}
	if len(template) == 0 {
		return nil
	}
	out := make([]schema.TelemetryEvent, 0, totalEvents)
	batch := 0
	for len(out) < totalEvents {
		offset := int64(batch) * 10000
		for _, ev := range template {
			if len(out) >= totalEvents {
				break
			}
			cp := ev.Clone()
			cp.Timestamp += offset
			cp.SessionID = fmt.Sprintf("%s-b%d", ev.SessionID, batch)
			cp.HostID = fmt.Sprintf("%s-b%d", ev.HostID, batch)
			cp.PrincipalID = fmt.Sprintf("%s-b%d", ev.PrincipalID, batch)
			out = append(out, cp)
		}
		batch++
	}
	return out
}

func writeJSON(stdout, stderr io.Writer, v any) int {
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		fmt.Fprintf(stderr, "json encode error: %v\n", err)
		return 1
	}
	return 0
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
