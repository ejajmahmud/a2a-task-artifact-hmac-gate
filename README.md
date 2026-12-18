# A2A Task Artifact HMAC Gate ⚡

<p align="center">
  <img src="assets/architecture.svg" alt="A2A Task Artifact HMAC Gate Architecture" width="100%">
</p>

<p align="center">
  <a href="https://github.com/ejajmahmud/a2a-task-artifact-hmac-gate/releases"><img src="https://img.shields.io/github/v/release/ejajmahmud/a2a-task-artifact-hmac-gate?color=blue&label=version" alt="GitHub release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT"></a>
  <a href="https://www.python.org/"><img src="https://img.shields.io/badge/python-3.9+-3776AB.svg?style=flat&logo=python&logoColor=white" alt="Python 3.9+"></a>
  <a href="https://github.com/ejajmahmud/a2a-task-artifact-hmac-gate/actions"><img src="https://img.shields.io/badge/tests-passing-brightgreen.svg" alt="Tests"></a>
</p>

**A2A Task Artifact HMAC Gate** is a production-ready developer tool and connector: Verifies Agent2Agent (A2A) TaskArtifactUpdateEvent and TaskStatusUpdateEvent webhook HMAC-SHA256 signatures, replay windows, nonces, and task state transitions.

---

## 🚀 Problem Statement

Agent2Agent push notifications deliver asynchronous TaskStatusUpdateEvent and TaskArtifactUpdateEvent callbacks over HTTP webhooks; unverified payloads, replayed nonces, or out-of-order state regressions can corrupt downstream task state and inject forged artifacts.

---

## ⚡ Architecture Flow

```mermaid
flowchart LR
    Hook["A2A Push Webhook"] --> Sig["HMAC-SHA256 + KeyID Gate"]
    Sig --> Replay["Timestamp & Nonce Cache"]
    Replay --> Kind{"Event Kind"}
    Kind -->|TaskStatusUpdateEvent| FSM["Monotonic State FSM"]
    Kind -->|TaskArtifactUpdateEvent| Art["Artifact & Chunk Check"]
    FSM --> Verdict["WebhookGateResult"]
    Art --> Verdict
```

---

## 📊 Performance Benchmarks

| Metric | Unsigned Webhook | Static Shared Token | A2A Task Artifact HMAC Gate | Improvement |
|---|---|---|---|---|
| Tamper Resistance | None | Header leakable | Canonical HMAC-SHA256 | **Cryptographic integrity** |
| Replay Protection | None | None | Skew window + nonce TTL | **Blocks webhook replays** |
| State Regression Guard | Overwrites blindly | Overwrites blindly | Monotonic FSM + chunk seq | **Terminal state safety** |

---

## 🛠️ Installation & Quickstart

```bash
pip install a2a_task_artifact_hmac_gate
```

### Python API

```python
import time
from a2a_task_artifact_hmac_gate import (
    A2ATaskStateTracker,
    InMemoryNonceCache,
    build_a2a_signature_header,
    verify_a2a_webhook,
)

secrets_map = {"k-2026": b"a2a-webhook-secret"}
now = int(time.time())
event = {
    "kind": "status-update",
    "taskId": "task-901",
    "contextId": "ctx-12",
    "status": {"state": "working", "timestamp": "2026-12-18T00:00:00Z"},
    "final": False,
}
hdr = build_a2a_signature_header(event, key_id="k-2026", secret=secrets_map["k-2026"], timestamp=now, nonce="n-77")
tracker = A2ATaskStateTracker()
res = verify_a2a_webhook(event, hdr, secrets=secrets_map, nonce_cache=InMemoryNonceCache(), tracker=tracker, now=now)
print(res.accepted, res.event_kind, res.state)
```

### CLI Usage

```bash
a2a-task-artifact-hmac-gate --help
```

---

## 📄 License

MIT License © 2026 Ejaj Mahmud
