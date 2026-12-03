#!/usr/bin/env python3
"""Redact sensitive data from an approval trace before sharing it.

A trace is one run of an InspectablePlan (the ``trace.jsonl`` format
from plan-trace / plan-trace-replay: one JSON event per line with
``step_id``, ``ts``, ``modality``, ``kind``, ``ref``, ``note``).
Traces are meant to be shared with reviewers, auditors and other
teams — but a step's free-text ``note`` often leaks the very things
the policy pack forbids sending out: email addresses, phone numbers,
API keys and tokens, passwords in ``key=value`` form, and credentials
embedded in URLs.

This tool rewrites the trace with every such value replaced by a
placeholder, and writes a redaction report (Markdown and JSON) that
says exactly what was found, where, and under which rule — so the
reviewer can trust the redacted copy without taking it on faith.
Text evidence files under ``--evidence-dir`` are redacted the same
way; the report records the SHA-256 of each redacted file, so the
redacted bundle stays verifiable like a plan-trace-export manifest.

Rules (applied in order; each hit is counted once):
- ``credential-url``: ``https://user:pass@host`` -> ``https://[CREDENTIALS]@``
- ``assignment``: ``api_key=...`` / ``token=...`` / ``password=...`` /
  ``secret=...`` -> ``api_key=[SECRET]`` (key name kept, value gone)
- ``secret``: ``sk-...``, ``ghp_...``, ``gho_...``, ``github_pat_...``,
  ``AKIA...``, ``xox[baprs]-...``, ``hf_...`` -> ``[SECRET]``
- ``email``: ``name@example.com`` -> ``[EMAIL]``
- ``phone``: international numbers with a ``+`` country code, and
  bare 10-digit runs (with spaces or dashes) -> ``[PHONE]``

Deliberately conservative: a bare 10-digit run is treated as a
possible phone number even when it might be an ID. Dates
(``2026-12-02``), times (``09:00:00``) and version numbers (``2.5``)
are left untouched.

Usage:
    python3 plan_trace_redact.py trace.jsonl [--out redacted.jsonl]
        [--md report.md] [--json report.json] [--check]
        [--evidence-dir DIR --evidence-out DIR]

Exit codes: 0 = clean, nothing found; 1 = redactions found (and
applied, unless --check); 3 = INVALID input (missing file, bad JSON,
missing fields). Stdlib only — no dependencies.
"""
import argparse
import hashlib
import json
import os
import re
import sys
from datetime import datetime, timezone

REQUIRED_FIELDS = ("step_id", "ts", "modality", "kind")
TEXT_EXTENSIONS = (".txt", ".md", ".json", ".svg", ".csv", ".log")

EMAIL = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
PHONE_CANDIDATE = re.compile(r"\+?\d[\d\s()\-]{7,}\d")
DATE_PREFIX = re.compile(r"(?:19|20)\d\d[\s\-]\d\d[\s\-]\d\d")
SECRET_TOKEN = re.compile(
    r"(?:sk-[A-Za-z0-9_\-]{8,}|ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}|"
    r"github_pat_[A-Za-z0-9_]{10,}|AKIA[0-9A-Z]{16}|"
    r"xox[baprs]-[A-Za-z0-9\-]{8,}|hf_[A-Za-z0-9]{10,})")
ASSIGNMENT = re.compile(
    r"(?i)\b(api[_-]?key|token|password|passwd|secret)\s*=\s*['\"]?"
    r"[^\s'\",}\]]+")
CRED_URL = re.compile(r"(https?://)[^\s/:@]+:[^\s/@]+@")


def _is_phone(candidate):
    """True when a digit run looks like a phone number, not a date.

    Accepts 10–16 digits (a bare 10-digit run is treated as a possible
    phone number — the conservative choice for a redaction tool).
    Rejects anything starting with an ISO date (``2026-12-02``).
    """
    if DATE_PREFIX.match(candidate):
        return False
    digits = re.sub(r"\D", "", candidate)
    return 10 <= len(digits) <= 16


def _phone_repl(match):
    return "[PHONE]" if _is_phone(match.group(0)) else match.group(0)


def redact_text(text):
    """Redact one string. Returns (redacted_text, {rule: count})."""
    counts = {}
    redacted = text

    def _sub(pattern, placeholder, rule, string, repl=None):
        found = pattern.findall(string)
        if not found:
            return string, 0
        if repl is not None:
            return pattern.sub(repl, string), len(found)
        return pattern.sub(placeholder, string), len(found)

    redacted, n = _sub(CRED_URL, None, "credential-url", redacted,
                       repl=lambda m: m.group(1) + "[CREDENTIALS]@")
    counts["credential-url"] = n
    redacted, n = _sub(ASSIGNMENT, None, "assignment", redacted,
                       repl=lambda m: m.group(1) + "=[SECRET]")
    counts["assignment"] = n
    redacted, n = _sub(SECRET_TOKEN, "[SECRET]", "secret", redacted)
    counts["secret"] = n
    redacted, n = _sub(EMAIL, "[EMAIL]", "email", redacted)
    counts["email"] = n
    phone_hits = [m for m in PHONE_CANDIDATE.finditer(redacted)
                  if _is_phone(m.group(0))]
    counts["phone"] = len(phone_hits)
    redacted = PHONE_CANDIDATE.sub(_phone_repl, redacted)
    return redacted, counts


def parse_ts(value, lineno):
    """Parse an ISO-8601 timestamp; raise ValueError with context."""
    try:
        ts = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        raise ValueError(f"line {lineno}: unparseable ts {value!r}")
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)
    return ts


def load_trace(path):
    """Load a trace.jsonl file. Returns a list of events in file order.

    Raises ValueError on any malformed line; FileNotFoundError when the
    file does not exist.
    """
    events = []
    with open(path, encoding="utf-8") as f:
        for lineno, line in enumerate(f, start=1):
            line = line.strip()
            if not line:
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"{path} line {lineno}: invalid JSON: {exc}")
            if not isinstance(event, dict):
                raise ValueError(f"{path} line {lineno}: event is not a JSON object")
            for field in REQUIRED_FIELDS:
                if field not in event or event[field] in (None, ""):
                    raise ValueError(f"{path} line {lineno}: missing field {field!r}")
            event = dict(event)
            event["ts"] = parse_ts(event["ts"], lineno)
            event.setdefault("ref", "")
            event.setdefault("note", "")
            events.append(event)
    if not events:
        raise ValueError(f"{path}: trace is empty")
    return events


def redact_trace(events):
    """Redact every event's ``note``. Returns (events, report_dict).

    The returned events keep the original field order and timestamps;
    only ``note`` changes. The report counts redactions per rule and
    records one finding per (line, field, rule) hit.
    """
    redacted_events = []
    findings = []
    by_rule = {"credential-url": 0, "assignment": 0, "secret": 0,
               "email": 0, "phone": 0}
    for lineno, event in enumerate(events, start=1):
        event = dict(event)
        note = event.get("note", "")
        if note:
            new_note, counts = redact_text(note)
            event["note"] = new_note
            for rule, count in counts.items():
                if count:
                    by_rule[rule] += count
                    findings.append({
                        "line": lineno,
                        "step_id": event["step_id"],
                        "field": "note",
                        "rule": rule,
                        "count": count,
                    })
        event["ts"] = parse_ts(event["ts"], lineno) \
            if isinstance(event["ts"], str) else event["ts"]
        event["ts"] = event["ts"].isoformat().replace("+00:00", "Z")
        redacted_events.append(event)
    return redacted_events, {
        "events": len(events),
        "redactions": sum(by_rule.values()),
        "by_rule": by_rule,
        "findings": findings,
        "evidence": [],
        "clean": sum(by_rule.values()) == 0,
    }


def redact_evidence(evidence_dir, evidence_out):
    """Redact text files in ``evidence_dir`` into ``evidence_out``.

    Returns a list of {file, redacted, redactions, sha256} records —
    the manifest for the redacted bundle. Non-text files are copied
    verbatim and marked redacted=false.
    """
    if not os.path.isdir(evidence_dir):
        raise FileNotFoundError(f"no such directory: {evidence_dir}")
    os.makedirs(evidence_out, exist_ok=True)
    records = []
    for name in sorted(os.listdir(evidence_dir)):
        src = os.path.join(evidence_dir, name)
        if not os.path.isfile(src):
            continue
        dst = os.path.join(evidence_out, name)
        if name.lower().endswith(TEXT_EXTENSIONS):
            with open(src, encoding="utf-8") as f:
                content = f.read()
            redacted, counts = redact_text(content)
            with open(dst, "w", encoding="utf-8") as f:
                f.write(redacted)
            records.append({
                "file": name,
                "redacted": sum(counts.values()) > 0,
                "redactions": sum(counts.values()),
                "sha256": hashlib.sha256(redacted.encode("utf-8")).hexdigest(),
            })
        else:
            with open(src, "rb") as f:
                data = f.read()
            with open(dst, "wb") as f:
                f.write(data)
            records.append({
                "file": name,
                "redacted": False,
                "redactions": 0,
                "sha256": hashlib.sha256(data).hexdigest(),
            })
    return records


def render_markdown(report):
    """Render the redaction report as Markdown."""
    lines = ["# Trace redaction report", ""]
    lines.append(f"- Trace: {report['trace']}")
    lines.append(f"- Events: {report['events']}")
    lines.append(f"- Redactions: {report['redactions']}")
    lines.append(f"- Verdict: {'CLEAN — nothing sensitive found' if report['clean'] else 'REDACTED — sensitive values replaced'}")
    lines.append("")
    lines.append("## By rule")
    lines.append("")
    for rule, count in report["by_rule"].items():
        lines.append(f"- {rule}: {count}")
    lines.append("")
    lines.append("## Findings")
    lines.append("")
    if not report["findings"]:
        lines.append("None — no email, phone, secret, credential URL or "
                     "key=value assignment in any note.")
    else:
        lines.append("| Line | Step | Field | Rule | Count |")
        lines.append("| ---: | --- | --- | --- | ---: |")
        for f in report["findings"]:
            lines.append(f"| {f['line']} | {f['step_id']} | {f['field']} | "
                         f"{f['rule']} | {f['count']} |")
    lines.append("")
    if report["evidence"]:
        lines.append("## Evidence files")
        lines.append("")
        lines.append("| File | Redacted | Values | SHA-256 |")
        lines.append("| --- | --- | ---: | --- |")
        for rec in report["evidence"]:
            lines.append(f"| {rec['file']} | "
                         f"{'yes' if rec['redacted'] else 'no'} | "
                         f"{rec['redactions']} | "
                         f"`{rec['sha256'][:16]}…` |")
        lines.append("")
    return "\n".join(lines)


def default_out_path(trace_path):
    """Default redacted-trace path: <stem>.redacted.jsonl next to input."""
    base, _ext = os.path.splitext(trace_path)
    return base + ".redacted.jsonl"


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Redact sensitive data from an approval trace.")
    parser.add_argument("trace", help="trace.jsonl file to redact")
    parser.add_argument("--out", dest="out",
                        help="write redacted trace here (default: "
                             "<trace>.redacted.jsonl)")
    parser.add_argument("--md", dest="md", help="write Markdown report here")
    parser.add_argument("--json", dest="json", help="write JSON report here")
    parser.add_argument("--check", action="store_true",
                        help="report only; write no files")
    parser.add_argument("--evidence-dir", dest="evidence_dir",
                        help="directory of evidence files to redact")
    parser.add_argument("--evidence-out", dest="evidence_out",
                        help="directory for redacted evidence files")
    args = parser.parse_args(argv)

    if args.evidence_dir and not args.evidence_out:
        print("error: --evidence-out is required with --evidence-dir",
              file=sys.stderr)
        return 3
    if args.evidence_out and not args.evidence_dir:
        print("error: --evidence-dir is required with --evidence-out",
              file=sys.stderr)
        return 3

    try:
        events = load_trace(args.trace)
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 3
    except ValueError as exc:
        print(f"error: invalid input: {exc}", file=sys.stderr)
        return 3

    redacted_events, report = redact_trace(events)
    report["trace"] = os.path.basename(args.trace)

    if args.evidence_dir:
        try:
            report["evidence"] = redact_evidence(args.evidence_dir,
                                                  args.evidence_out)
        except FileNotFoundError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 3
        report["redactions"] += sum(
            rec["redactions"] for rec in report["evidence"])
        report["clean"] = (report["redactions"] == 0
                           and not report["findings"])

    if args.check:
        print(render_markdown(report))
        return 0 if report["clean"] else 1

    out_path = args.out or default_out_path(args.trace)
    with open(out_path, "w", encoding="utf-8") as f:
        for event in redacted_events:
            f.write(json.dumps(event) + "\n")
    if args.md:
        with open(args.md, "w", encoding="utf-8") as f:
            f.write(render_markdown(report))
    if args.json:
        with open(args.json, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2)
            f.write("\n")
    print(f"{report['events']} events, {report['redactions']} redaction(s) "
          f"-> {out_path}")
    return 0 if report["clean"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
