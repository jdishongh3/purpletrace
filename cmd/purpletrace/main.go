package main

import (
	"encoding/json"
	"flag"
	"fmt"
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
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	switch os.Args[1] {
	case "eval":
		runEval(os.Args[2:])
	case "qa":
		runQA(os.Args[2:])
	case "matrix":
		runMatrix(os.Args[2:])
	case "bench":
		runBench(os.Args[2:])
	case "rules":
		runRules(os.Args[2:])
	case "version", "--version", "-v":
		fmt.Printf("purpletrace v%s (zero-dependency Go Purple-Team ATT&CK x ATLAS Correlation & QA Engine)\n", version)
	case "help", "--help", "-h":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", os.Args[1])
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Print(`purpletrace — Zero-Dependency Purple-Team MITRE ATT&CK × ATLAS Detection Coverage & QA Engine

Usage:
  purpletrace eval   [--rules path.json] [--report out.html]   Evaluate ruleset on synthetic corpus & export HTML/SVG scorecard
  purpletrace qa     [--rules path.json]                       Run 5-perturbation Rule Robustness QA (Grades A–F)
  purpletrace matrix [--rules path.json]                       Print ATT&CK × ATLAS coverage matrix & prioritized blind spots
  purpletrace bench  [--rules path.json] [--events 50000]      Benchmark compiled stateful correlation throughput (events/sec)
  purpletrace rules  [--rules path.json]                       List loaded defensive detection rules
  purpletrace version                                          Show binary version
`)
}

func loadRuleset(path string) schema.Ruleset {
	var (
		rs  schema.Ruleset
		err error
	)
	if path == "" {
		rs, err = schema.LoadRulesetBytes(rules.DefaultRulesJSON)
	} else {
		rs, err = schema.LoadRulesetFile(path)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "error loading ruleset: %v\n", err)
		os.Exit(1)
	}
	return rs
}

func runEval(args []string) {
	fs := flag.NewFlagSet("eval", flag.ExitOnError)
	rulesPath := fs.String("rules", "", "Optional path to custom JSON ruleset (defaults to embedded ATT&CK x ATLAS v1)")
	reportPath := fs.String("report", "", "Optional output path for self-contained HTML/SVG executive report")
	_ = fs.Parse(args)

	rs := loadRuleset(*rulesPath)
	eng, err := engine.Compile(rs)
	if err != nil {
		fmt.Fprintf(os.Stderr, "compile error: %v\n", err)
		os.Exit(1)
	}

	scenarios := corpus.BuildSyntheticCorpus()
	killChains := corpus.BuildKillChainScenarios()
	score := metrics.Evaluate(eng, scenarios, killChains)

	if *reportPath != "" {
		qaRep, err := robustness.RunQA(rs, scenarios)
		if err != nil {
			fmt.Fprintf(os.Stderr, "qa error: %v\n", err)
			os.Exit(1)
		}
		evPerSec := measureThroughput(eng, scenarios, 25000)
		if err := report.WriteHTML(*reportPath, score, qaRep, evPerSec); err != nil {
			fmt.Fprintf(os.Stderr, "write report error: %v\n", err)
			os.Exit(1)
		}
		fmt.Fprintf(os.Stderr, "Wrote HTML/SVG Purple-Team scorecard report to %s\n", *reportPath)
	}

	printJSON(score)
}

func runQA(args []string) {
	fs := flag.NewFlagSet("qa", flag.ExitOnError)
	rulesPath := fs.String("rules", "", "Optional path to custom JSON ruleset")
	_ = fs.Parse(args)

	rs := loadRuleset(*rulesPath)
	qaRep, err := robustness.RunQA(rs, corpus.BuildSyntheticCorpus())
	if err != nil {
		fmt.Fprintf(os.Stderr, "qa error: %v\n", err)
		os.Exit(1)
	}
	printJSON(qaRep)
}

func runMatrix(args []string) {
	fs := flag.NewFlagSet("matrix", flag.ExitOnError)
	rulesPath := fs.String("rules", "", "Optional path to custom JSON ruleset")
	_ = fs.Parse(args)

	rs := loadRuleset(*rulesPath)
	eng, err := engine.Compile(rs)
	if err != nil {
		fmt.Fprintf(os.Stderr, "compile error: %v\n", err)
		os.Exit(1)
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
	printJSON(out)
}

func runBench(args []string) {
	fs := flag.NewFlagSet("bench", flag.ExitOnError)
	rulesPath := fs.String("rules", "", "Optional path to custom JSON ruleset")
	eventCount := fs.Int("events", 50000, "Total synthetic telemetry events to correlate")
	_ = fs.Parse(args)

	rs := loadRuleset(*rulesPath)
	eng, err := engine.Compile(rs)
	if err != nil {
		fmt.Fprintf(os.Stderr, "compile error: %v\n", err)
		os.Exit(1)
	}
	scenarios := corpus.BuildSyntheticCorpus()
	stream := buildBenchStream(scenarios, *eventCount)

	// Warmup
	_ = eng.EvaluateStream(stream[:minInt(2000, len(stream))])

	start := time.Now()
	alerts := eng.EvaluateStream(stream)
	elapsed := time.Since(start)
	evPerSec := float64(len(stream)) / elapsed.Seconds()
	usPerEvent := (float64(elapsed.Microseconds())) / float64(len(stream))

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
		ElapsedMS:      math.Round(float64(elapsed.Microseconds())/10.0) / 100.0,
		EventsPerSec:   math.Round(evPerSec),
		MicrosPerEvent: math.Round(usPerEvent*1000.0) / 1000.0,
	}
	printJSON(out)
}

func runRules(args []string) {
	fs := flag.NewFlagSet("rules", flag.ExitOnError)
	rulesPath := fs.String("rules", "", "Optional path to custom JSON ruleset")
	_ = fs.Parse(args)

	rs := loadRuleset(*rulesPath)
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
	printJSON(struct {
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
	start := time.Now()
	_ = eng.EvaluateStream(stream)
	elapsed := time.Since(start)
	if elapsed <= 0 {
		return 0
	}
	return float64(len(stream)) / elapsed.Seconds()
}

func buildBenchStream(scenarios []schema.Scenario, totalEvents int) []schema.TelemetryEvent {
	var template []schema.TelemetryEvent
	for _, sc := range scenarios {
		template = append(template, sc.Events...)
	}
	out := make([]schema.TelemetryEvent, 0, totalEvents)
	batch := 0
	for len(out) < totalEvents {
		offset := int64(batch * 10000)
		for _, ev := range template {
			if len(out) >= totalEvents {
				break
			}
			cp := ev.Clone()
			cp.Timestamp += offset
			cp.SessionID = fmt.Sprintf("%s-b%d", ev.SessionID, batch)
			cp.HostID = fmt.Sprintf("%s-b%d", ev.HostID, batch)
			out = append(out, cp)
		}
		batch++
	}
	return out
}

func printJSON(v any) {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		fmt.Fprintf(os.Stderr, "json encode error: %v\n", err)
		os.Exit(1)
	}
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
