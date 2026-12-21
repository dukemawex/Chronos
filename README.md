# Chronos Threat-Hunting SDK

Chronos is a defensive threat-hunting package with Python and TypeScript implementations. It parses security logs, correlates events chronologically, applies detection rules, scores findings, and generates Markdown incident-response reports.

The project vision is to identify "low and slow" advanced persistent threats that resemble legitimate activity over long periods. The current checked-in core engines are deterministic parsers, hunters, and report generators. They do not call OpenRouter, Gemini, or another LLM in the main analysis path, so the original long-context AI vision should not be mistaken for the present implementation.

## How it works

### Python

- `chronos/parsers/` normalizes SSH/auth, AWS CloudTrail, and network logs into timestamped events. `chronos/analyzer.py` can auto-detect the format or accept an explicit type for each file.
- `chronos/hunters/` applies the registered base and APT hunters to the combined event set. Findings include severity, hypotheses, evidence, timelines, and suggested mitigations.
- `chronos/scoring.py` and `chronos/report.py` produce threat scores and either a Threat Intelligence Report or a SOC Security Brief.
- `chronos_cli.py` provides the command-line interface. The structured `AnalysisResult` is also available to Python callers.

### TypeScript

- `src/parsers/cloudtrail.ts` parses raw CloudTrail JSON strings.
- `src/engine.ts` implements periodic-activity, brute-force, IAM-change, S3-policy, and new-IP-to-IAM-chain hunters. It scores the highest-confidence findings and renders Security Brief and Threat Intelligence reports.
- `src/index.ts` exports the parser, analysis function, individual hunters, scoring helpers, types, and report generators. `npm run build` writes the package to `dist/`.

The detections and MITRE ATT&CK references are hypotheses for analyst review, not confirmed compromises. Validate findings against the original logs and your incident-response process before taking action.

## Python usage

Python 3.11 or newer is recommended. The analysis code uses the standard library; `requirements.txt` installs pytest for the tests.

```bash
python -m pip install -r requirements.txt
python chronos_cli.py sample_logs/auth.log sample_logs/cloudtrail.json --report threat-intel --output report.md
python -m pytest
```

Omit `--output` to print the report to stdout. Use `--report security-brief` for the alternative format. To override auto-detection, supply one `--type` per input file in the same order, with choices `ssh`, `auth`, `cloudtrail`, or `network`:

```bash
python chronos_cli.py auth.log cloudtrail.json --type ssh --type cloudtrail
```

## TypeScript usage

```bash
npm install
npm run build
npm test
```

The tests use Jest and `tests/mock_logs.json`. Package consumers can import `analyse`, `generateSecurityBrief`, and `generateThreatIntelReport` from the built package. The TypeScript `analyse` function accepts raw CloudTrail strings, unlike the broader Python file-based interface.

## Operational notes

- Sample inputs are in `sample_logs/`; additional format guidance is in `sample_logs/README.md`.
- Logs and generated reports can contain sensitive identity, network, and cloud-infrastructure data. Protect them accordingly.
- No external AI credentials are required by the current deterministic core path.

## Verification scope

This README update is documentation-only. No parser, hunter, test suite, build, or live log analysis was run during this update.
