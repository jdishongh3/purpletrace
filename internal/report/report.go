// Package report renders a self-contained, zero-CDN dark-mode HTML/SVG
// Purple-Team Detection Coverage & Rule Robustness QA Executive Report.
package report

import (
	"fmt"
	"html"
	"math"
	"os"
	"path/filepath"
	"strings"

	"github.com/jdishongh3/purpletrace/internal/metrics"
	"github.com/jdishongh3/purpletrace/internal/robustness"
)

// RenderHTML returns a standalone zero-CDN HTML document with an inline SVG
// MITRE ATLAS x MITRE ATT&CK coverage heatmap, blind-spot remediation cards,
// cross-plane kill-chain interception analysis, and 5-perturbation Rule QA matrix.
func RenderHTML(score metrics.ScorecardReport, qa robustness.QAReport, eventsPerSec float64) string {
	var b strings.Builder

	recallPct := score.Recall * 100.0
	fprPct := score.FPR * 100.0
	precPct := score.Precision * 100.0
	recLo := score.RecallCI95.Lower * 100.0
	recHi := score.RecallCI95.Upper * 100.0
	fprLo := score.FPRCI95.Lower * 100.0
	fprHi := score.FPRCI95.Upper * 100.0

	if math.IsNaN(eventsPerSec) || math.IsInf(eventsPerSec, 0) || eventsPerSec < 0 {
		eventsPerSec = 0
	}

	svgHeatmap := renderCoverageSVG(score)

	b.WriteString(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>PurpleTrace — MITRE ATT&amp;CK × ATLAS Purple-Team Scorecard &amp; Rule QA</title>
<style>
  :root {
    --bg: #080d16;
    --card: #0f1726;
    --card2: #131e31;
    --border: #1f2f49;
    --text: #e6eefb;
    --muted: #93a7c6;
    --accent: #a855f7;
    --cyan: #22d3ee;
    --green: #10b981;
    --red: #f43f5e;
    --amber: #f59e0b;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, sans-serif;
    background: var(--bg);
    color: var(--text);
    line-height: 1.55;
  }
  .wrap { max-width: 1180px; margin: 0 auto; padding: 32px 20px 64px; }
  header {
    display: flex; flex-wrap: wrap; justify-content: space-between; align-items: flex-end;
    gap: 16px; border-bottom: 1px solid var(--border); padding-bottom: 22px; margin-bottom: 28px;
  }
  .badge {
    display: inline-block; padding: 4px 10px; border-radius: 999px; font-size: 12px;
    font-weight: 600; letter-spacing: 0.04em; background: rgba(168,85,247,0.16);
    color: #d8b4fe; border: 1px solid rgba(168,85,247,0.38); margin-bottom: 8px;
  }
  h1 { margin: 0; font-size: 28px; letter-spacing: -0.02em; }
  .sub { color: var(--muted); font-size: 14px; margin-top: 6px; max-width: 760px; }
  .nav-links { display: flex; gap: 10px; flex-wrap: wrap; }
  .nav-links a {
    text-decoration: none; font-size: 13px; font-weight: 600; padding: 8px 14px;
    border-radius: 8px; border: 1px solid var(--border); background: var(--card); color: var(--text);
  }
  .nav-links a.primary {
    background: linear-gradient(135deg, #9333ea, #0891b2); border-color: transparent; color: #fff;
  }
  .kpi-grid {
    display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
    gap: 14px; margin-bottom: 28px;
  }
  .kpi {
    background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 16px 18px;
  }
  .kpi .label { font-size: 12px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.05em; }
  .kpi .val { font-size: 26px; font-weight: 700; margin-top: 4px; }
  .kpi .meta { font-size: 12px; color: var(--muted); margin-top: 4px; }
  .val.green { color: var(--green); }
  .val.cyan { color: var(--cyan); }
  .val.purple { color: #c084fc; }
  .val.amber { color: var(--amber); }
  .panel {
    background: var(--card); border: 1px solid var(--border); border-radius: 14px;
    padding: 22px; margin-bottom: 24px;
  }
  .panel h2 { margin: 0 0 6px; font-size: 18px; }
  .panel .desc { color: var(--muted); font-size: 13px; margin: 0 0 18px; }
  .svg-wrap { overflow-x: auto; background: #0a101d; border: 1px solid var(--border); border-radius: 10px; padding: 12px; }
  svg { display: block; width: 100%; height: auto; }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th, td { padding: 10px 12px; border-bottom: 1px solid var(--border); text-align: left; }
  th { color: var(--muted); font-weight: 600; font-size: 12px; text-transform: uppercase; letter-spacing: 0.04em; background: var(--card2); }
  .pill {
    display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 700;
  }
  .pill-ok { background: rgba(16,185,129,0.16); color: #34d399; border: 1px solid rgba(16,185,129,0.35); }
  .pill-gap { background: rgba(244,63,94,0.16); color: #fb7185; border: 1px solid rgba(244,63,94,0.35); }
  .pill-crit { background: rgba(244,63,94,0.18); color: #fda4af; }
  .pill-high { background: rgba(245,158,11,0.18); color: #fcd34d; }
  .pill-med { background: rgba(34,211,238,0.16); color: #67e8f9; }
  .pill-atlas { background: rgba(168,85,247,0.18); color: #d8b4fe; }
  .pill-attack { background: rgba(34,211,238,0.16); color: #67e8f9; }
  .gap-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(340px, 1fr)); gap: 14px; }
  .gap-card {
    background: var(--card2); border: 1px solid rgba(244,63,94,0.4); border-left: 4px solid var(--red);
    border-radius: 10px; padding: 16px;
  }
  .gap-card h3 { margin: 6px 0; font-size: 15px; }
  .blueprint {
    margin-top: 10px; padding: 10px 12px; background: #080d16; border: 1px solid var(--border);
    border-radius: 8px; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; color: #cbd5e1;
  }
  .grade-A { color: #34d399; font-weight: 800; }
  .grade-B { color: #fbbf24; font-weight: 800; }
  .grade-F { color: #fb7185; font-weight: 800; }
  footer { margin-top: 32px; color: var(--muted); font-size: 12px; text-align: center; }
  footer a { color: var(--cyan); text-decoration: none; }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <span class="badge">PURPLETRACE v1.0 • DEFENSIVE PURPLE-TEAM TELEMETRY SCORECARD</span>
      <h1>MITRE ATT&amp;CK × MITRE ATLAS Coverage &amp; Rule Robustness QA</h1>
      <div class="sub">
        Generated directly by the zero-dependency Go correlation engine (<code>purpletrace eval</code>) over
        `)
	b.WriteString(fmt.Sprintf(`100%% synthetic non-weaponized telemetry fixtures (%d technique emulations + %d benign operational baselines + %d cross-plane kill chains).
      </div>
    </div>
    <div class="nav-links">
      <a class="primary" href="./heatmap.html">Launch Interactive Heatmap Lab</a>
      <a href="./index.html">Overview</a>
      <a href="https://github.com/jdishongh3/purpletrace">GitHub Repo</a>
    </div>
  </header>
`, score.MaliciousScenarios, score.BenignScenarios, len(score.KillChainResults)))

	// KPI cards
	b.WriteString(`<section class="kpi-grid">`)
	b.WriteString(fmt.Sprintf(`
    <div class="kpi">
      <div class="label">Detection Recall (TPR)</div>
      <div class="val purple">%.1f%%</div>
      <div class="meta">%d/%d techniques • Wilson 95%% [%.1f%%, %.1f%%]</div>
    </div>`, recallPct, score.TP, score.MaliciousScenarios, recLo, recHi))
	b.WriteString(fmt.Sprintf(`
    <div class="kpi">
      <div class="label">False Positive Rate</div>
      <div class="val green">%.1f%%</div>
      <div class="meta">%d/%d benign • Wilson 95%% [%.1f%%, %.1f%%]</div>
    </div>`, fprPct, score.FP, score.BenignScenarios, fprLo, fprHi))
	b.WriteString(fmt.Sprintf(`
    <div class="kpi">
      <div class="label">Precision / F1 Score</div>
      <div class="val cyan">%.3f</div>
      <div class="meta">Precision %.1f%% • %d rules active</div>
    </div>`, score.F1Score, precPct, score.RulesLoaded))
	b.WriteString(fmt.Sprintf(`
    <div class="kpi">
      <div class="label">Mean / P95 MTTD</div>
      <div class="val cyan">%.1fs / %.1fs</div>
      <div class="meta">Sliding-window causal correlation</div>
    </div>`, score.MeanMTTDSeconds, score.P95MTTDSeconds))
	avgDepth := 0.0
	if len(score.KillChainResults) > 0 {
		totalDepth := 0
		for _, kc := range score.KillChainResults {
			totalDepth += kc.DefenseDepth
		}
		avgDepth = float64(totalDepth) / float64(len(score.KillChainResults))
	}
	b.WriteString(fmt.Sprintf(`
    <div class="kpi">
      <div class="label">Kill-Chain Interception</div>
      <div class="val green">%d / %d</div>
      <div class="meta">%.1fx avg defense-in-depth rules per chain</div>
    </div>`, score.KillChainIntercepted, len(score.KillChainResults), avgDepth))
	b.WriteString(fmt.Sprintf(`
    <div class="kpi">
      <div class="label">Rule Robustness QA</div>
      <div class="val green">%d/%d Grade A</div>
      <div class="meta">Mean %.0f/100 • %.0fk ev/sec engine</div>
    </div>`, qa.GradeACount, qa.TotalRules, qa.MeanScore, eventsPerSec/1000.0))
	b.WriteString(`</section>`)

	// SVG Coverage Matrix Panel
	b.WriteString(`
  <section class="panel">
    <h2>Unified MITRE ATLAS (AI/Agentic) × MITRE ATT&amp;CK (Enterprise) Coverage Matrix</h2>
    <p class="desc">Side-by-side Purple-Team scorecard comparing deployed rule detections against synthetic adversary-emulation scenarios, highlighting actionable blind spots.</p>
    <div class="svg-wrap">`)
	b.WriteString(svgHeatmap)
	b.WriteString(`</div>
  </section>`)

	// Prioritized Blind-Spot Remediation Panel
	b.WriteString(`
  <section class="panel">
    <h2>Prioritized Detection Blind-Spot Remediation Queue</h2>
    <p class="desc">Uncovered techniques ranked by Severity × Tactic Risk Priority Score with ready-to-implement detection blueprints.</p>
    <div class="gap-grid">`)
	if len(score.BlindSpots) == 0 {
		b.WriteString(`<div style="color:#34d399;font-weight:700;font-size:13.5px;">Zero blind spots detected — 100% of synthetic techniques are covered.</div>`)
	}
	for _, gap := range score.BlindSpots {
		fwClass := "pill-attack"
		if gap.Framework == "ATLAS" {
			fwClass = "pill-atlas"
		}
		sevClass := severityPillClass(gap.Severity)
		b.WriteString(fmt.Sprintf(`
      <div class="gap-card">
        <div>
          <span class="pill %s">%s</span>
          <span class="pill pill-gap">BLIND SPOT • PRIORITY %d/100</span>
          <span class="pill %s">%s</span>
        </div>
        <h3>%s — %s</h3>
        <div style="font-size:13px;color:var(--muted);">Tactic: <strong>%s</strong> • Scenario: <code>%s</code></div>
        <div class="blueprint"><strong>Recommended Rule:</strong> %s<br><br>%s</div>
      </div>`,
			fwClass,
			html.EscapeString(gap.Framework),
			gap.PriorityScore,
			sevClass,
			html.EscapeString(gap.Severity),
			html.EscapeString(gap.TechniqueID),
			html.EscapeString(gap.TechniqueName),
			html.EscapeString(gap.Tactic),
			html.EscapeString(gap.ScenarioID),
			html.EscapeString(gap.RecommendedRuleTitle),
			html.EscapeString(gap.DetectionBlueprint),
		))
	}
	b.WriteString(`</div></section>`)

	// Cross-Plane Kill-Chain Panel
	b.WriteString(`
  <section class="panel">
    <h2>Cross-Plane Kill-Chain Defense-in-Depth Validation (ATLAS → ATT&amp;CK)</h2>
    <p class="desc">Evaluates whether multi-stage synthetic trajectories crossing AI context and Linux host boundaries trigger multiple independent detection layers.</p>
    <div style="overflow-x:auto;">
    <table>
      <thead>
        <tr>
          <th>Chain ID</th>
          <th>Cross-Plane Trajectory</th>
          <th>Techniques</th>
          <th>First Alert</th>
          <th>Defense Depth</th>
          <th>Fired Defensive Rules</th>
        </tr>
      </thead>
      <tbody>`)
	for _, kc := range score.KillChainResults {
		firstAlertCell := fmt.Sprintf("Event #%d / %d", kc.FirstAlertEvent, kc.TotalEvents)
		depthBadge := fmt.Sprintf(`<span class="pill pill-ok">%d Independent Layers</span>`, kc.DefenseDepth)
		firedCell := html.EscapeString(strings.Join(kc.FiredRuleIDs, ", "))
		if !kc.Intercepted {
			firstAlertCell = fmt.Sprintf("Unintercepted (0 / %d)", kc.TotalEvents)
			depthBadge = `<span class="pill pill-gap">0 Layers (UNINTERCEPTED)</span>`
			firedCell = "None"
		}
		b.WriteString(fmt.Sprintf(`
        <tr>
          <td><code>%s</code></td>
          <td><strong>%s</strong></td>
          <td><code>%s</code></td>
          <td>%s</td>
          <td>%s</td>
          <td><code>%s</code></td>
        </tr>`,
			html.EscapeString(kc.ChainID),
			html.EscapeString(kc.Name),
			html.EscapeString(strings.Join(kc.Techniques, " → ")),
			firstAlertCell,
			depthBadge,
			firedCell,
		))
	}
	b.WriteString(`</tbody></table></div></section>`)

	// 5-Perturbation Rule Robustness QA Panel
	b.WriteString(`
  <section class="panel">
    <h2>5-Perturbation Rule Robustness QA Matrix</h2>
    <p class="desc">Every rule is stress-tested in isolation under Case/Normalization Drift, 25x Benign Noise Interleaving, +3600s / 80% Window Clock Jitter, Optional SIEM Enrichment Omission, and 60-Scenario Benign FP Stress Replay.</p>
    <div style="overflow-x:auto;">
    <table>
      <thead>
        <tr>
          <th>Rule ID</th>
          <th>Framework / Technique</th>
          <th>Stages</th>
          <th>Case Drift</th>
          <th>Noise x25</th>
          <th>Clock Jitter</th>
          <th>Field Drop</th>
          <th>Benign FP</th>
          <th>Score / Grade</th>
        </tr>
      </thead>
      <tbody>`)
	for _, r := range qa.Results {
		fwClass := "pill-attack"
		if r.Framework == "ATLAS" {
			fwClass = "pill-atlas"
		}
		gradeClass := "grade-A"
		if r.Grade == "B" || r.Grade == "C" {
			gradeClass = "grade-B"
		} else if r.Grade == "D" || r.Grade == "F" {
			gradeClass = "grade-F"
		}
		b.WriteString(fmt.Sprintf(`
        <tr>
          <td><code>%s</code></td>
          <td><span class="pill %s">%s</span> <code>%s</code></td>
          <td>%d</td>`,
			html.EscapeString(r.RuleID),
			fwClass,
			html.EscapeString(r.Framework),
			html.EscapeString(r.TechniqueID),
			r.Stages,
		))
		for _, p := range r.Perturbations {
			if p.Passed {
				b.WriteString(`<td><span class="pill pill-ok">PASS</span></td>`)
			} else {
				b.WriteString(`<td><span class="pill pill-gap">FAIL</span></td>`)
			}
		}
		b.WriteString(fmt.Sprintf(`<td class="%s">%d / %s</td></tr>`, gradeClass, r.Score, html.EscapeString(r.Grade)))
	}
	b.WriteString(`</tbody></table></div></section>`)

	b.WriteString(`
  <footer>
    Built by <a href="https://github.com/jdishongh3">Jacob William Dishongh (@jdishongh3)</a> •
    Part of the 6-Layer Enterprise Agentic Security &amp; Purple-Team Stack •
    Strictly defensive synthetic telemetry validation (see <code>SECURITY.md</code>).
  </footer>
</div>
</body>
</html>`)

	return b.String()
}

func renderCoverageSVG(score metrics.ScorecardReport) string {
	var atlas []metrics.TechniqueCoverage
	var attack []metrics.TechniqueCoverage
	for _, t := range score.TechniqueMatrix {
		if t.Framework == "ATLAS" {
			atlas = append(atlas, t)
		} else {
			attack = append(attack, t)
		}
	}

	maxRows := len(atlas)
	if len(attack) > maxRows {
		maxRows = len(attack)
	}
	rowH := 52
	topOffset := 78
	svgH := topOffset + maxRows*rowH + 34
	svgW := 1120

	var s strings.Builder
	s.WriteString(fmt.Sprintf(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" role="img" aria-label="MITRE ATLAS and MITRE ATT&amp;CK Detection Coverage Matrix">`, svgW, svgH))
	s.WriteString(`<defs>
    <linearGradient id="hdrAtlas" x1="0" y1="0" x2="1" y2="0"><stop offset="0%" stop-color="#7e22ce"/><stop offset="100%" stop-color="#a855f7"/></linearGradient>
    <linearGradient id="hdrAttack" x1="0" y1="0" x2="1" y2="0"><stop offset="0%" stop-color="#0e7490"/><stop offset="100%" stop-color="#06b6d4"/></linearGradient>
  </defs>`)
	s.WriteString(fmt.Sprintf(`<rect x="0" y="0" width="%d" height="%d" rx="10" fill="#0a101d"/>`, svgW, svgH))

	// Column headers
	atlasHit, attackHit := 0, 0
	for _, t := range atlas {
		if t.Status == "DETECTED" {
			atlasHit++
		}
	}
	for _, t := range attack {
		if t.Status == "DETECTED" {
			attackHit++
		}
	}

	s.WriteString(fmt.Sprintf(`<rect x="18" y="16" width="532" height="44" rx="8" fill="url(#hdrAtlas)"/>
  <text x="34" y="43" fill="#ffffff" font-family="system-ui,sans-serif" font-size="15" font-weight="700">MITRE ATLAS (AI &amp; Agentic Threats)</text>
  <text x="534" y="43" text-anchor="end" fill="#f3e8ff" font-family="ui-monospace,monospace" font-size="13" font-weight="700">%d / %d DETECTED (%.1f%%)</text>`,
		atlasHit, len(atlas), pct(atlasHit, len(atlas))))

	s.WriteString(fmt.Sprintf(`<rect x="570" y="16" width="532" height="44" rx="8" fill="url(#hdrAttack)"/>
  <text x="586" y="43" fill="#ffffff" font-family="system-ui,sans-serif" font-size="15" font-weight="700">MITRE ATT&amp;CK (Host, IAM &amp; Network)</text>
  <text x="1086" y="43" text-anchor="end" fill="#cffafe" font-family="ui-monospace,monospace" font-size="13" font-weight="700">%d / %d DETECTED (%.1f%%)</text>`,
		attackHit, len(attack), pct(attackHit, len(attack))))

	drawColumn := func(items []metrics.TechniqueCoverage, x int) {
		for i, item := range items {
			y := topOffset + i*rowH
			fill := "#0f2922"
			stroke := "#10b981"
			badgeFill := "#065f46"
			badgeTxt := "#6ee7b7"
			statusLbl := "DETECTED"
			metaTxt := fmt.Sprintf("%s • %ds", strings.Join(item.FiredRules, ","), item.MTTDSeconds)
			if item.Status != "DETECTED" {
				fill = "#2d121c"
				stroke = "#f43f5e"
				badgeFill = "#881337"
				badgeTxt = "#fda4af"
				statusLbl = "BLIND SPOT"
				metaTxt = fmt.Sprintf("Priority %d/100", item.PriorityScore)
			}

			techName := truncate(item.TechniqueName, 36)
			s.WriteString(fmt.Sprintf(`<rect x="%d" y="%d" width="532" height="44" rx="8" fill="%s" stroke="%s" stroke-width="1.2"/>`, x, y, fill, stroke))
			s.WriteString(fmt.Sprintf(`<text x="%d" y="%d" fill="#f8fafc" font-family="ui-monospace,monospace" font-size="12" font-weight="700">%s</text>`, x+14, y+19, html.EscapeString(item.TechniqueID)))
			s.WriteString(fmt.Sprintf(`<text x="%d" y="%d" fill="#cbd5e1" font-family="system-ui,sans-serif" font-size="12">%s</text>`, x+108, y+19, html.EscapeString(techName)))
			s.WriteString(fmt.Sprintf(`<text x="%d" y="%d" fill="#94a3b8" font-family="system-ui,sans-serif" font-size="11">Tactic: %s  |  %s</text>`, x+14, y+36, html.EscapeString(item.Tactic), html.EscapeString(metaTxt)))
			s.WriteString(fmt.Sprintf(`<rect x="%d" y="%d" width="96" height="22" rx="11" fill="%s"/>`, x+424, y+11, badgeFill))
			s.WriteString(fmt.Sprintf(`<text x="%d" y="%d" text-anchor="middle" fill="%s" font-family="system-ui,sans-serif" font-size="10.5" font-weight="700">%s</text>`, x+472, y+25, badgeTxt, statusLbl))
		}
	}

	drawColumn(atlas, 18)
	drawColumn(attack, 570)

	// Legend footer
	ly := svgH - 12
	s.WriteString(fmt.Sprintf(`<text x="18" y="%d" fill="#94a3b8" font-family="system-ui,sans-serif" font-size="11.5">Green = Validated by synthetic scenario (%.1f%% FPR across %d benign operational baselines)  |  Crimson = Actionable blind spot queued for detection engineering</text>`, ly, score.FPR*100.0, score.BenignScenarios))
	s.WriteString(`</svg>`)
	return s.String()
}

// WriteHTML renders and atomically writes the HTML report to `outPath`.
// Writing via a unique temp file in the target directory + Rename prevents
// partial/corrupted files on crash and avoids following pre-existing symlinks at outPath.
func WriteHTML(outPath string, score metrics.ScorecardReport, qa robustness.QAReport, eventsPerSec float64) error {
	if strings.TrimSpace(outPath) == "" {
		return fmt.Errorf("report output path must not be empty")
	}
	content := RenderHTML(score, qa, eventsPerSec)
	dir := filepath.Dir(outPath)
	tmp, err := os.CreateTemp(dir, ".purpletrace-report-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp report file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmp.WriteString(content); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp report file: %w", err)
	}
	if err := tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp report file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp report file: %w", err)
	}
	if err := os.Rename(tmpPath, outPath); err != nil {
		return fmt.Errorf("commit report file %s: %w", outPath, err)
	}
	cleanup = false
	return nil
}

func severityPillClass(severity string) string {
	switch strings.ToUpper(severity) {
	case "CRITICAL":
		return "pill-crit"
	case "HIGH":
		return "pill-high"
	default:
		return "pill-med"
	}
}

func pct(k, n int) float64 {
	if n == 0 {
		return 0
	}
	return 100.0 * float64(k) / float64(n)
}

func truncate(s string, maxLen int) string {
	if maxLen <= 0 {
		return ""
	}
	runes := []rune(s)
	if len(runes) <= maxLen {
		return s
	}
	if maxLen == 1 {
		return "…"
	}
	return string(runes[:maxLen-1]) + "…"
}
