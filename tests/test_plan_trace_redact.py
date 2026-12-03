"""Tests for plan_trace_redact."""
import hashlib
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import plan_trace_redact as ptr


def event(step_id="s1", note="plain note", kind="note", ts="2026-12-03T09:00:00Z"):
    return {"step_id": step_id, "ts": ts, "modality": "text",
            "kind": kind, "ref": "", "note": note}


class TestRules(unittest.TestCase):
    def test_email_redacted(self):
        text, counts = ptr.redact_text("mail anubhav@example.com please")
        self.assertEqual(text, "mail [EMAIL] please")
        self.assertEqual(counts["email"], 1)

    def test_phone_variants_redacted(self):
        text, counts = ptr.redact_text("call +91 98765 43210 or 98765-43210")
        self.assertEqual(text, "call [PHONE] or [PHONE]")
        self.assertEqual(counts["phone"], 2)

    def test_secret_tokens_redacted(self):
        text, counts = ptr.redact_text(
            "keys sk-proj-abcdefgh12345678 and ghp_abcdefghij1234567890")
        self.assertEqual(text, "keys [SECRET] and [SECRET]")
        self.assertEqual(counts["secret"], 2)

    def test_assignment_keeps_key_name(self):
        text, counts = ptr.redact_text("login with password=hunter2 now")
        self.assertEqual(text, "login with password=[SECRET] now")
        self.assertEqual(counts["assignment"], 1)

    def test_credential_url_redacted(self):
        text, counts = ptr.redact_text(
            "from https://bot:secretpass@internal.example.com/data")
        self.assertEqual(text, "from https://[CREDENTIALS]@internal.example.com/data")
        self.assertEqual(counts["credential-url"], 1)

    def test_clean_text_untouched(self):
        # Dates, times and version numbers must survive redaction.
        raw = "version 2.5 released 2026-12-02 at 09:00:00, 5 steps shown"
        text, counts = ptr.redact_text(raw)
        self.assertEqual(text, raw)
        self.assertEqual(sum(counts.values()), 0)


class TestTrace(unittest.TestCase):
    def test_redact_trace_reports_findings(self):
        events, report = ptr.redact_trace([
            event(note="mail anubhav@example.com"),
            event(step_id="s2", note="all good"),
        ])
        self.assertEqual(report["redactions"], 1)
        self.assertEqual(report["by_rule"]["email"], 1)
        self.assertFalse(report["clean"])
        self.assertEqual(events[0]["note"], "mail [EMAIL]")
        self.assertEqual(events[1]["note"], "all good")
        self.assertEqual(report["findings"][0]["line"], 1)
        self.assertEqual(report["findings"][0]["rule"], "email")

    def test_redacting_redacted_output_finds_nothing(self):
        events, report = ptr.redact_trace(
            [event(note="mail anubhav@example.com and call 9876543210")])
        again, report2 = ptr.redact_trace(events)
        self.assertTrue(report2["clean"])
        self.assertEqual(report2["redactions"], 0)

    def test_invalid_trace_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = os.path.join(tmp, "bad.jsonl")
            with open(bad, "w", encoding="utf-8") as f:
                f.write('{"step_id": "s1", "ts": "not-a-date", "modality": "text", "kind": "note"}\n')
            with self.assertRaises(ValueError):
                ptr.load_trace(bad)
            with self.assertRaises(FileNotFoundError):
                ptr.load_trace(os.path.join(tmp, "missing.jsonl"))


class TestCli(unittest.TestCase):
    def _write_trace(self, tmp, name, lines):
        path = os.path.join(tmp, name)
        with open(path, "w", encoding="utf-8") as f:
            f.write("\n".join(json.dumps(e) for e in lines) + "\n")
        return path

    def test_check_mode_writes_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._write_trace(tmp, "t.jsonl",
                                     [event(note="mail a@b.com")])
            code = ptr.main(["--check", path])
            self.assertEqual(code, 1)
            self.assertEqual(os.listdir(tmp), ["t.jsonl"])

    def test_clean_trace_exits_zero(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._write_trace(tmp, "t.jsonl", [event()])
            code = ptr.main(["--check", path])
            self.assertEqual(code, 0)

    def test_evidence_redaction_and_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            ev_in = os.path.join(tmp, "ev")
            ev_out = os.path.join(tmp, "ev-redacted")
            os.makedirs(ev_in)
            with open(os.path.join(ev_in, "note.txt"), "w", encoding="utf-8") as f:
                f.write("contact anubhav@example.com\n")
            records = ptr.redact_evidence(ev_in, ev_out)
            self.assertEqual(len(records), 1)
            self.assertTrue(records[0]["redacted"])
            self.assertEqual(records[0]["redactions"], 1)
            with open(os.path.join(ev_out, "note.txt"), encoding="utf-8") as f:
                content = f.read()
            self.assertEqual(content, "contact [EMAIL]\n")
            self.assertEqual(records[0]["sha256"],
                             hashlib.sha256(content.encode()).hexdigest())


if __name__ == "__main__":
    unittest.main()
