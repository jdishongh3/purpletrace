# Security Policy & Responsible Purple-Team Scope

## Strictly Defensive & Synthetic Telemetry Design

`purpletrace` is a **defensive Purple-Team Detection Engineering, MITRE ATT&CK × MITRE ATLAS Coverage Analytics, and SIEM/EDR Rule Quality-Assurance Engine**.

By design, this repository **exclusively operates on abstract, non-weaponized synthetic telemetry records** (structured JSON audit metadata) and **strictly excludes**:
- Live exploit code, shellcode, malware, C2 implants, or offensive network tools
- Live prompt-injection or jailbreak payload corpora targeting production LLMs
- Unpatched vendor vulnerability reproduction scripts

Enterprise purple teams can plug internal, authorized telemetry replays into `purpletrace` behind their own access controls to measure detection recall (TPR), false-positive rate (FPR), Mean Time to Detect (MTTD), Wilson 95% confidence bounds, and rule resilience against telemetry-pipeline drift.

## Reporting a Vulnerability

Please report security defects privately via GitHub Security Advisories at `https://github.com/jdishongh3/purpletrace/security/advisories/new`.
