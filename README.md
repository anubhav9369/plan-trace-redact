# plan-trace-redact

Redact sensitive data from an approval trace before sharing it.

A trace is one run of an InspectablePlan (the `trace.jsonl` format
from
[plan-trace](https://github.com/anubhav9369/plan-trace):
one JSON event per line with `step_id`, `ts`, `modality`, `kind`,
`ref`, `note`). Traces are meant to be shared with reviewers,
auditors and other teams — but a step's free-text `note` often leaks
the very things the policy pack forbids sending out: email
addresses, phone numbers, API keys and tokens, passwords in
`key=value` form, and credentials embedded in URLs.

This tool rewrites the trace with every such value replaced by a
placeholder, and writes a redaction report (Markdown and JSON) that
says exactly what was found, where, and under which rule — so the
reviewer can trust the redacted copy without taking it on faith.
Text evidence files are redacted the same way; the report records
the SHA-256 of each redacted file, so the redacted bundle stays
verifiable like a
[plan-trace-export](https://github.com/anubhav9369/plan-trace-export)
manifest.

Rules: credential URLs (`https://user:pass@host`), `key=value`
assignments (`api_key=…`, `token=…`, `password=…`), secret tokens
(`sk-…`, `ghp_…`, `gho_…`, `github_pat_…`, `AKIA…`, `xox[baprs]-…`,
`hf_…`), emails, and phone numbers (international with a `+` country
code, and bare 10-digit runs). Deliberately conservative: a bare
10-digit run is treated as a possible phone number even when it
might be an ID. Dates (`2026-12-02`), times (`09:00:00`) and version
numbers (`2.5`) are left untouched.

Part of the Week 4 multimodal-tracing toolset for
BRJP26100123 — Building Trustworthy AI Systems through Explainability
and Human-in-the-Loop Control (BITS-RMIT).

## Usage

```bash
python3 plan_trace_redact.py trace.jsonl [--out redacted.jsonl]
    [--md report.md] [--json report.json] [--check]
    [--evidence-dir DIR --evidence-out DIR]
```

Exit codes: `0` = clean, nothing found; `1` = redactions found (and
applied, unless `--check`); `3` = INVALID input (missing file, bad
JSON, missing fields). Stdlib only — no dependencies.

## Example

`examples/leaky-trace.jsonl` has 5 events: an email, a phone number,
an `sk-…` key and a credential URL hiding in the notes, plus one
clean event (`version 2.5 released 2026-12-02` — untouched). The
redacted trace and report (`examples/redacted-trace.jsonl`,
`examples/redaction-report.md`) catch all four, and the evidence
note (`examples/evidence/note.txt` → `examples/redacted-evidence/`)
loses its email, phone and `ghp_…` token:

```bash
python3 plan_trace_redact.py examples/leaky-trace.jsonl \
    --out examples/redacted-trace.jsonl \
    --md examples/redaction-report.md --json examples/redaction-report.json \
    --evidence-dir examples/evidence --evidence-out examples/redacted-evidence
# 5 events, 7 redaction(s) -> examples/redacted-trace.jsonl

python3 plan_trace_redact.py examples/clean-trace.jsonl --check
# ... Verdict: CLEAN — nothing sensitive found
```

## Tests

```bash
python3 -m unittest discover -s tests -v
```
