# DetectionOps

## Detection-as-Code Platform for Continuous Rule Development and Validation

DetectionOps is a Detection-as-Code platform designed to automate the lifecycle of cybersecurity detection rules.

The project uses Sigma as a vendor-neutral detection rule format and aims to provide a repeatable workflow for rule development, validation, attack-based testing, performance evaluation, analysis, and deployment.

## Detection Lifecycle

Sigma Rule
→ Validation
→ Attack Simulation
→ Security Telemetry
→ Detection Testing
→ Performance Evaluation
→ ATT&CK Analysis
→ SIEM Translation
→ CI/CD Deployment

## Project Modules

- `rules/` — Sigma detection rules
- `validator/` — Rule validation engine
- `telemetry/` — Security telemetry processing
- `attacks/` — Attack simulation definitions
- `testing/` — Dynamic detection testing
- `analysis/` — Detection performance and ATT&CK analysis
- `translation/` — SIEM rule translation
- `cicd/` — CI/CD automation
- `dashboard/` — DetectionOps dashboard
- `reports/` — Generated reports
- `tests/` — Software tests
- `docs/` — Project documentation

## Current Status

Phase 1 — Detection Rule Repository

Initial Sigma detection rule:
`suspicious_powershell.yml`
