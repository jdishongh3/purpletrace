# PurpleTrace — Unified MITRE ATT&CK × MITRE ATLAS Purple-Team Detection & Rule QA Engine

[![CI](https://github.com/jdishongh3/purpletrace/actions/workflows/ci.yml/badge.svg)](https://github.com/jdishongh3/purpletrace/actions/workflows/ci.yml)
[![Go 1.22+](https://img.shields.io/badge/Go-1.22%2B-00ADD8?logo=go&logoColor=white)](https://go.dev/)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0%20external-10b981)](go.mod)
[![License: MIT](https://img.shields.io/badge/License-MIT-a855f7.svg)](LICENSE)

> **Interactive Browser Lab:** [MITRE ATT&CK × ATLAS Coverage & Rule QA Lab](https://jdishongh3.github.io/purpletrace/heatmap.html)
> **Live CLI-Generated Scorecard:** [Executive Purple-Team Scorecard & SVG Matrix](https://jdishongh3.github.io/purpletrace/report.html)
> **Project Home:** [https://jdishongh3.github.io/purpletrace/](https://jdishongh3.github.io/purpletrace/)

**PurpleTrace** is a zero-dependency, single-binary (`3.1 MB`) Go engine for **threat-informed Purple-Team detection engineering**, **stateful sliding-window SIEM correlation**, **statistical MITRE ATT&CK × MITRE ATLAS coverage analytics**, and **5-perturbation Detection Rule Robustness QA**.

Enterprise AI deployments create a dangerous telemetry split: AI red teams model attacks in **MITRE ATLAS** (indirect prompt injection, MCP manifest drift, memory poisoning, subagent integrity laundering), while SOC teams write SIEM rules in **MITRE ATT&CK** (host credential reads, IMDS queries, kernel syscalls, cross-tenant IAM abuse, ledger tampering). **PurpleTrace** unifies both taxonomies inside a single high-throughput correlation and quality-assurance engine (`~992k events/sec`, `1.0 µs/event`) so defenders can continuously verify coverage, surface prioritized blind spots, and catch brittle SIEM rules *before* deployment.

---

## Key Capabilities & Measured Performance

| Capability | Measured Result (`purpletrace` v1.0) |
|---|---|
| **Binary Footprint & Dependencies** | **`3.1 MB`** stripped static Go binary • **`0` external Go modules** |
| **Stateful Sliding-Window Engine** | **`~992,487 events/sec`** (`1.008 µs/event`) across 12 compiled rules (`50,000` events in `50.38 ms`) |
| **Unified Coverage (Baseline v1)** | **`12 / 14` (`85.7%`)** Recall • 95% Wilson CI **`[60.1%, 96.0%]`** (`6/7` ATLAS + `6/7` ATT&CK) |
| **False Positive Rate** | **`0 / 60` (`0.0%`)** across benign operational baselines • 95% Wilson CI **`[0.0%, 6.0%]`** |
| **Precision / F1 / MTTD** | **`100.0%` Precision** • **`0.923` F1** • **`6.42 s` Mean MTTD** (`31.0 s` P95) |
| **Cross-Plane Kill-Chain Depth** | **`3 / 3` (`100%`)** ATLAS→ATT&CK synthetic chains intercepted with **`3` independent defensive layers** each |
| **Blind-Spot Gap Discovery** | Automatically flags uncovered **`T1048`** (Priority `85/100`) & **`AML.T0048`** (Priority `78/100`) with rule blueprints |
| **5-Perturbation Rule QA** | **`12 / 12` Grade A (`100/100`)** • Proven unit tests downgrade brittle case-sensitive / noisy rules |

---

## Architecture

```text
  Synthetic Telemetry Corpus (74 Labeled Scenarios + 3 Cross-Plane Kill Chains)
        │  14 Technique Emulations (7 ATLAS + 7 ATT&CK) + 60 Benign Operational Baselines
        ▼
  ┌───────────────────────────────────────────────────────────────────────────┐
  │  Compiled Stateful Correlation Engine  (internal/engine)                  │
  │  • Pre-compiled case-insensitive predicates, numeric bounds, sets, regex  │
  │  • Per-entity sliding-window chains (session_id / host_id / principal_id) │
  │  • ~992k events/sec • Exact per-alert causal event IDs & MTTD seconds     │
  └───────────────────┬───────────────────────────────────┬───────────────────┘
                      │                                   │
                      ▼                                   ▼
  ┌──────────────────────────────────────┐  ┌───────────────────────────────────────┐
  │  Statistical Scorecard & Gap Engine  │  │  5-Perturbation Rule Robustness QA    │
  │  (internal/metrics)                  │  │  (internal/robustness)                │
  │  • Exact Wilson 95% CIs (TPR & FPR)  │  │  1. CaseNormalizationDrift (UPPER)    │
  │  • ATT&CK × ATLAS Matrix             │  │  2. NoiseInterleaving (25x benign)    │
  │  • Risk-Scored Blind-Spot Blueprints │  │  3. ClockJitterSkew (+3600s / 80% W)  │
  │  • Cross-Plane Defense-in-Depth      │  │  4. OptionalFieldOmission (SIEM lag)  │
  │                                      │  │  5. BenignFPStressReplay (60 traces)  │
  └───────────────────┬──────────────────┘  └───────────────────┬───────────────────┘
                      └────────────────────┬────────────────────┘
                                           ▼
                    Zero-CDN Executive HTML/SVG Report & Interactive Lab
                         (docs/report.html  +  docs/heatmap.html)
```

### Statistical Rigor (Exact Wilson 95% Confidence Bounds)

Instead of reporting fragile point percentages on small Purple-Team validation suites, PurpleTrace computes exact Wilson score intervals for both Detection Recall (TPR) and False Positive Rate (FPR):

$$\text{CI}_{95}(k, n) = \frac{\hat{p} + \frac{z^2}{2n} \pm z\sqrt{\frac{\hat{p}(1-\hat{p})}{n} + \frac{z^2}{4n^2}}}{1 + \frac{z^2}{n}}, \quad \hat{p} = \frac{k}{n}, \quad z = 1.96$$

---

## 5-Perturbation Rule Robustness QA

Production SIEM detections rarely fail on clean lab samples — they silently break when log collectors drift in casing, drop enrichment tags, reorder timestamps, or experience burst background traffic. `purpletrace qa` isolates every rule and grades it (`A`–`F`, 0–100) across five automated stress perturbations:

1. **Case/Normalization Drift (`CaseNormalizationDrift`)** — Alternates `event_kind` casing and uppercases string telemetry attributes to catch brittle `eq`/`in` predicates that should use `eq_ci`/`in_ci`.
2. **Noise Event Interleaving (`NoiseInterleaving`)** — Injects `25` benign background events (same-entity and mixed-entity) between every multi-stage correlation step.
3. **Clock Jitter & Window Stretch (`ClockJitterSkew`)** — Offsets timestamps by `+3600s` and stretches multi-stage intervals to `80%` of each rule's sliding correlation window.
4. **Optional Enrichment Omission (`OptionalFieldOmission`)** — Strips non-core collector attributes (`region`, `collector_version`, `source_channel`, `vault_namespace`) to catch over-coupled rules.
5. **Benign FP Stress Replay (`BenignFPStressReplay`)** — Replays all `60` benign operational baseline scenarios against the single rule in isolation to guarantee `0` false positives.

---

## Quick Start

```bash
git clone https://github.com/jdishongh3/purpletrace.git
cd purpletrace

# Build the zero-dependency static binary
go build -trimpath -ldflags="-s -w" -o ./purpletrace ./cmd/purpletrace

# Run full test suite (correlation engine, Wilson metrics, 5-perturbation QA)
go test -v ./...

# Evaluate embedded ATT&CK x ATLAS ruleset and generate an HTML/SVG scorecard
./purpletrace eval --report ./docs/report.html

# Grade every detection rule against 5 telemetry-pipeline perturbations
./purpletrace qa

# Inspect prioritized blind-spot gaps (AML.T0048, T1048) and rule blueprints
./purpletrace matrix

# Benchmark compiled stateful correlation throughput (50,000 events)
./purpletrace bench --events 50000
```

You can also evaluate any custom JSON ruleset by passing `--rules /path/to/custom-rules.json` to `eval`, `qa`, `matrix`, `bench`, or `rules`.

---

## Responsible Defensive Scope

In strict adherence to responsible security engineering (see [SECURITY.md](SECURITY.md)), **PurpleTrace** is a **purely defensive Purple-Team detection-engineering and telemetry-analytics platform**. It contains **zero** offensive attack code, exploit payloads, C2 tooling, live network scanners, or live prompt-injection/jailbreak strings. All evaluation scenarios operate on abstract, non-weaponized synthetic JSON telemetry records.

---

## Part of the `@jdishongh3` 6-Pillar Enterprise Agentic Security Stack

| Layer | Repository | Language | Core Security Primitive |
|---|---|---|---|
| **1. Doctrine & Reference** | [jdishongh3/trajectory-gap](https://github.com/jdishongh3/trajectory-gap) | Python / Pydantic v2 | Two-Room Airlock, MCP Manifest Pinning, Commit Ladders & `TCR@N` (Companion to *The Trajectory Gap*, ISBN `979-8-1541-3749-9`) |
| **2. Runtime Proxy Enforcement** | [jdishongh3/mcp-lattice](https://github.com/jdishongh3/mcp-lattice) | Zero-Dep Python | Dual-Lattice IFC + 7-Channel Canary Exfiltration + MCP Rug-Pull Quarantine Proxy (`~38.5 µs` p50) |
| **3. Formal Verification & CI** | [jdishongh3/flowproof](https://github.com/jdishongh3/flowproof) | Zero-Dep Python | Bounded Model Checker ($\Phi_1\dots\Phi_6$), Exact Min-Hitting-Set Solver, SHA-256 Proof Certificates & SARIF 2.1.0 |
| **4. Cryptographic Delegation** | [jdishongh3/capchain](https://github.com/jdishongh3/capchain) | Zero-Dep Python + Web Crypto | NDSS HMAC-SHA256 Macaroons, 3P HITL Discharges, Anti-Taint-Laundering & RFC 6962 Merkle Audit Receipts |
| **5. OS Kernel Containment** | [jdishongh3/agentcage](https://github.com/jdishongh3/agentcage) | Zero-Dep Go | Unprivileged Landlock LSM + Hand-Assembled `seccomp-BPF` (41 insns) + Linux Namespaces (`9/9` live kernel probes blocked) |
| **6. Purple-Team Detection & QA** | **[jdishongh3/purpletrace](https://github.com/jdishongh3/purpletrace)** | **Zero-Dep Go** | **Unified MITRE ATT&CK × ATLAS Stateful Correlation (`~992k ev/sec`), Blind-Spot Blueprints & 5-Perturbation Rule QA** |

---

## Author

**Jacob William Dishongh** (`@jdishongh3`) — Principal AI Security Architect, Adversarial Systems Researcher & Author of *The Trajectory Gap: Hostile Context, Agent Boundaries, and the New Doctrine of Enterprise AI Security* (ISBN `979-8-1541-3749-9`).
