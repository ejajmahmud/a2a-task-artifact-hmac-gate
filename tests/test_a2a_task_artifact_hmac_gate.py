"""Unit tests for a2a-task-artifact-hmac-gate."""
import io
import json
import tempfile
import time
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from a2a_task_artifact_hmac_gate import (
    A2AGateError,
    A2ATaskStateTracker,
    InMemoryNonceCache,
    build_a2a_signature_header,
    verify_a2a_webhook,
)
from a2a_task_artifact_hmac_gate.cli import main as cli_main


class TestA2aTaskArtifactHmacGate(unittest.TestCase):
    def test_accepts_valid_lifecycle_and_artifact_chunks(self) -> None:
        secrets_map = {"k1": b"secret-1"}
        cache = InMemoryNonceCache()
        tracker = A2ATaskStateTracker()
        now = 1700000000

        s1 = {"kind": "status-update", "taskId": "t1", "status": {"state": "submitted"}, "final": False}
        a1 = {"kind": "artifact-update", "taskId": "t1", "append": False, "lastChunk": False, "artifact": {"artifactId": "a1", "parts": [{"kind": "text", "text": "p1"}]}}
        a2 = {"kind": "artifact-update", "taskId": "t1", "append": True, "lastChunk": True, "artifact": {"artifactId": "a1", "parts": [{"kind": "text", "text": "p2"}]}}
        s2 = {"kind": "status-update", "taskId": "t1", "status": {"state": "completed"}, "final": True}

        for idx, ev in enumerate((s1, a1, a2, s2)):
            hdr = build_a2a_signature_header(ev, "k1", secrets_map["k1"], timestamp=now + idx, nonce=f"n{idx}")
            res = verify_a2a_webhook(ev, hdr, secrets_map, nonce_cache=cache, tracker=tracker, now=now + idx)
            self.assertTrue(res.accepted)

    def test_blocks_tampered_signature_and_nonce_replay(self) -> None:
        secrets_map = {"k1": b"secret-1"}
        cache = InMemoryNonceCache()
        ev = {"kind": "status-update", "taskId": "t2", "status": {"state": "working"}, "final": False}
        hdr = build_a2a_signature_header(ev, "k1", secrets_map["k1"], timestamp=1700000000, nonce="dup")
        ok = verify_a2a_webhook(ev, hdr, secrets_map, nonce_cache=cache, now=1700000010)
        self.assertTrue(ok.accepted)

        replay = verify_a2a_webhook(ev, hdr, secrets_map, nonce_cache=cache, now=1700000020)
        self.assertFalse(replay.accepted)
        self.assertIn("NONCE_REPLAYED", {f.code for f in replay.findings})

        tampered = dict(ev, taskId="t-other")
        bad = verify_a2a_webhook(tampered, hdr, secrets_map, nonce_cache=cache, now=1700000020)
        self.assertFalse(bad.accepted)
        self.assertIn("INVALID_HMAC_SIGNATURE", {f.code for f in bad.findings})

    def test_blocks_replay_window_and_terminal_regression(self) -> None:
        secrets_map = {"k1": b"s"}
        tracker = A2ATaskStateTracker()
        done = {"kind": "status-update", "taskId": "t3", "status": {"state": "completed"}, "final": True}
        hdr1 = build_a2a_signature_header(done, "k1", b"s", timestamp=1700000000, nonce="a")
        self.assertTrue(verify_a2a_webhook(done, hdr1, secrets_map, tracker=tracker, now=1700000000).accepted)

        regress = {"kind": "status-update", "taskId": "t3", "status": {"state": "working"}, "final": False}
        hdr2 = build_a2a_signature_header(regress, "k1", b"s", timestamp=1700000005, nonce="b")
        res = verify_a2a_webhook(regress, hdr2, secrets_map, tracker=tracker, now=1700002000)
        self.assertFalse(res.accepted)
        codes = {f.code for f in res.findings}
        self.assertIn("REPLAY_WINDOW_EXCEEDED", codes)
        self.assertIn("TERMINAL_STATE_IMMUTABLE", codes)

    def test_blocks_artifact_append_after_last_chunk(self) -> None:
        secrets_map = {"k1": b"s"}
        tracker = A2ATaskStateTracker()
        a1 = {"kind": "artifact-update", "taskId": "t4", "append": False, "lastChunk": True, "artifact": {"artifactId": "a1", "parts": [{"kind": "text", "text": "done"}]}}
        a2 = {"kind": "artifact-update", "taskId": "t4", "append": True, "lastChunk": True, "artifact": {"artifactId": "a1", "parts": [{"kind": "text", "text": "extra"}]}}
        h1 = build_a2a_signature_header(a1, "k1", b"s", timestamp=1700000000, nonce="x1")
        h2 = build_a2a_signature_header(a2, "k1", b"s", timestamp=1700000001, nonce="x2")
        self.assertTrue(verify_a2a_webhook(a1, h1, secrets_map, tracker=tracker, now=1700000000).accepted)
        res2 = verify_a2a_webhook(a2, h2, secrets_map, tracker=tracker, now=1700000001)
        self.assertFalse(res2.accepted)
        self.assertIn("ARTIFACT_ALREADY_FINALIZED", {f.code for f in res2.findings})

    def test_rejects_malformed_header_or_payload(self) -> None:
        with self.assertRaises(A2AGateError):
            verify_a2a_webhook({"kind": "unknown"}, "t=1,n=a,kid=k,v1=00", {"k": b"s"})
        with self.assertRaises(A2AGateError):
            verify_a2a_webhook({"kind": "status-update", "taskId": "t", "status": {"state": "working"}}, "bad-header", {"k": b"s"})

    def test_cli_demo_and_input(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli_main(["--demo"])
        self.assertEqual(rc, 0)
        parsed = json.loads(buf.getvalue())
        self.assertTrue(parsed["demo"])
        self.assertTrue(parsed["results"][0]["result"]["accepted"])
        self.assertFalse(parsed["results"][3]["result"]["accepted"])

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "hook.json"
            now = int(time.time())
            ev = {"kind": "status-update", "taskId": "cli-t", "status": {"state": "working"}, "final": False}
            sig = build_a2a_signature_header(ev, "k1", b"cli-sec", timestamp=now, nonce="cli-n")
            p.write_text(json.dumps({"payload": ev, "signature_header": sig, "secrets": {"k1": "cli-sec"}}), encoding="utf-8")
            out = io.StringIO()
            with redirect_stdout(out):
                rc2 = cli_main(["--input", str(p)])
            self.assertEqual(rc2, 0)
            self.assertTrue(json.loads(out.getvalue())["accepted"])
