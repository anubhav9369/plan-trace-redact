# Trace redaction report

- Trace: leaky-trace.jsonl
- Events: 5
- Redactions: 7
- Verdict: REDACTED — sensitive values replaced

## By rule

- credential-url: 1
- assignment: 0
- secret: 1
- email: 1
- phone: 1

## Findings

| Line | Step | Field | Rule | Count |
| ---: | --- | --- | --- | ---: |
| 1 | s1 | note | email | 1 |
| 2 | s1 | note | phone | 1 |
| 3 | s2 | note | secret | 1 |
| 4 | s2 | note | credential-url | 1 |

## Evidence files

| File | Redacted | Values | SHA-256 |
| --- | --- | ---: | --- |
| note.txt | yes | 3 | `3d625671cc0eb53f…` |
