"""CLI entrypoint for a2a-task-artifact-hmac-gate."""
import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from .core import (
    A2AGateError,
    A2ATaskStateTracker,
    InMemoryNonceCache,
    build_a2a_signature_header,
    verify_a2a_webhook,
)


def _demo_cases() -> List[Dict[str, Any]]:
    now = int(time.time())
    secrets_map = {"k1": b"demo-a2a-hmac-key"}
    e1 = {"kind": "status-update", "taskId": "task-1", "status": {"state": "working"}, "final": False}
    e2 = {
        "kind": "artifact-update",
        "taskId": "task-1",
        "append": False,
        "lastChunk": True,
        "artifact": {"artifactId": "art-1", "parts": [{"kind": "text", "text": "Report ready"}]},
    }
    e3 = {"kind": "status-update", "taskId": "task-1", "status": {"state": "completed"}, "final": True}
    e4_regress = {"kind": "status-update", "taskId": "task-1", "status": {"state": "working"}, "final": False}
    return [
        {"label": "status_working", "payload": e1, "sig": build_a2a_signature_header(e1, "k1", secrets_map["k1"], now, "n1"), "secrets": secrets_map, "now": now},
        {"label": "artifact_final", "payload": e2, "sig": build_a2a_signature_header(e2, "k1", secrets_map["k1"], now, "n2"), "secrets": secrets_map, "now": now},
        {"label": "status_completed", "payload": e3, "sig": build_a2a_signature_header(e3, "k1", secrets_map["k1"], now, "n3"), "secrets": secrets_map, "now": now},
        {"label": "illegal_post_terminal_regression", "payload": e4_regress, "sig": build_a2a_signature_header(e4_regress, "k1", secrets_map["k1"], now, "n4"), "secrets": secrets_map, "now": now},
    ]


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="a2a-task-artifact-hmac-gate", description="Verify A2A webhook HMAC signatures and lifecycle transitions.")
    parser.add_argument("--demo", action="store_true", help="Run built-in A2A webhook gate demo sequence")
    parser.add_argument("--input", type=str, help="Path to JSON bundle {payload, signature_header, secrets}")
    args = parser.parse_args(argv)

    cache = InMemoryNonceCache()
    tracker = A2ATaskStateTracker()

    if args.demo:
        results = []
        for item in _demo_cases():
            res = verify_a2a_webhook(
                payload=item["payload"],
                signature_header=item["sig"],
                secrets=item["secrets"],
                nonce_cache=cache,
                tracker=tracker,
                now=item["now"],
            )
            results.append({"case": item["label"], "result": res.to_dict()})
        print(json.dumps({"demo": True, "results": results}, indent=2))
        return 0

    if not args.input:
        parser.error("Provide --input <file.json> or --demo")

    try:
        data = json.loads(Path(args.input).read_text(encoding="utf-8"))
        secrets_map = {k: str(v).encode("utf-8") for k, v in dict(data["secrets"]).items()}
        res = verify_a2a_webhook(
            payload=data["payload"],
            signature_header=data["signature_header"],
            secrets=secrets_map,
            nonce_cache=cache,
            tracker=tracker,
        )
    except (OSError, KeyError, json.JSONDecodeError, A2AGateError) as exc:
        print(json.dumps({"error": str(exc)}, indent=2), file=sys.stderr)
        return 1

    print(json.dumps(res.to_dict(), indent=2))
    return 0 if res.accepted else 1


if __name__ == "__main__":
    raise SystemExit(main())
