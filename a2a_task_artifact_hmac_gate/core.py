"""Core A2A webhook signature, replay, artifact chunk, and lifecycle state verifier."""
import hashlib
import hmac
import json
import secrets
import time
from dataclasses import dataclass
from typing import Any, Dict, List, Mapping, Optional, Set, Tuple


TERMINAL_STATES: Set[str] = {"completed", "failed", "canceled", "rejected"}
ALL_STATES: Set[str] = {
    "submitted",
    "working",
    "input-required",
    "auth-required",
    "completed",
    "failed",
    "canceled",
    "rejected",
}
ALLOWED_TRANSITIONS: Dict[str, Set[str]] = {
    "submitted": {"submitted", "working", "input-required", "auth-required", "completed", "failed", "canceled", "rejected"},
    "working": {"working", "input-required", "auth-required", "completed", "failed", "canceled"},
    "input-required": {"input-required", "working", "auth-required", "completed", "failed", "canceled"},
    "auth-required": {"auth-required", "working", "input-required", "completed", "failed", "canceled"},
    "completed": set(),
    "failed": set(),
    "canceled": set(),
    "rejected": set(),
}


class A2AGateError(ValueError):
    """Raised when an A2A webhook payload or signature header is malformed."""


@dataclass(frozen=True)
class A2AWebhookPolicy:
    """Verification policy for A2A push notification webhooks."""

    max_clock_skew_seconds: int = 300
    nonce_ttl_seconds: int = 600
    allow_artifact_after_terminal: bool = False
    require_monotonic_artifact_chunks: bool = True


@dataclass(frozen=True)
class WebhookFinding:
    """Verification finding emitted by the A2A webhook gate."""

    code: str
    severity: str
    message: str

    def to_dict(self) -> Dict[str, Any]:
        return {"code": self.code, "severity": self.severity, "message": self.message}


@dataclass(frozen=True)
class WebhookGateResult:
    """Outcome of verifying an A2A TaskStatusUpdateEvent or TaskArtifactUpdateEvent."""

    accepted: bool
    event_kind: str
    task_id: str
    state: Optional[str]
    key_id: str
    findings: Tuple[WebhookFinding, ...]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "accepted": self.accepted,
            "event_kind": self.event_kind,
            "task_id": self.task_id,
            "state": self.state,
            "key_id": self.key_id,
            "findings": [f.to_dict() for f in self.findings],
        }


class InMemoryNonceCache:
    """TTL-bounded nonce deduplication cache for A2A push webhooks."""

    def __init__(self) -> None:
        self._seen: Dict[str, int] = {}

    def check_and_store(self, key_id: str, nonce: str, now: int, ttl_seconds: int) -> bool:
        """Return True if nonce is fresh and recorded; False if replayed."""
        expired = [k for k, exp in self._seen.items() if exp <= now]
        for k in expired:
            del self._seen[k]
        composite = f"{key_id}:{nonce}"
        if composite in self._seen:
            return False
        self._seen[composite] = now + max(1, ttl_seconds)
        return True


class A2ATaskStateTracker:
    """Tracks monotonic A2A task states and artifact chunk sequences per taskId."""

    def __init__(self) -> None:
        self._states: Dict[str, str] = {}
        self._artifact_chunks: Dict[Tuple[str, str], int] = {}
        self._artifact_closed: Set[Tuple[str, str]] = set()

    def current_state(self, task_id: str) -> Optional[str]:
        return self._states.get(task_id)

    def validate_status(self, task_id: str, next_state: str, commit: bool = True) -> Optional[WebhookFinding]:
        if next_state not in ALL_STATES:
            return WebhookFinding("UNKNOWN_TASK_STATE", "high", f"Unknown A2A task state {next_state!r}.")
        prev = self._states.get(task_id)
        if prev is not None:
            if prev in TERMINAL_STATES:
                return WebhookFinding(
                    "TERMINAL_STATE_IMMUTABLE",
                    "critical",
                    f"Task {task_id} already in terminal state {prev!r}; cannot transition to {next_state!r}.",
                )
            if next_state not in ALLOWED_TRANSITIONS.get(prev, set()):
                return WebhookFinding(
                    "INVALID_STATE_TRANSITION",
                    "high",
                    f"Transition {prev!r} -> {next_state!r} is disallowed for task {task_id}.",
                )
        if commit:
            self._states[task_id] = next_state
        return None

    def validate_artifact_chunk(
        self,
        task_id: str,
        artifact_id: str,
        append: bool,
        last_chunk: bool,
        allow_after_terminal: bool,
        commit: bool = True,
    ) -> Optional[WebhookFinding]:
        state = self._states.get(task_id)
        if state in TERMINAL_STATES and not allow_after_terminal:
            return WebhookFinding(
                "ARTIFACT_AFTER_TERMINAL_STATE",
                "high",
                f"Cannot append artifact {artifact_id} after task {task_id} reached {state!r}.",
            )
        key = (task_id, artifact_id)
        if key in self._artifact_closed:
            return WebhookFinding(
                "ARTIFACT_ALREADY_FINALIZED",
                "high",
                f"Artifact {artifact_id} for task {task_id} already received lastChunk=true.",
            )
        prev_chunks = self._artifact_chunks.get(key, 0)
        if prev_chunks > 0 and not append:
            return WebhookFinding(
                "ARTIFACT_OVERWRITE_WITHOUT_APPEND",
                "medium",
                f"Artifact {artifact_id} already started; subsequent chunk requires append=true.",
            )
        if commit:
            self._artifact_chunks[key] = prev_chunks + 1
            if last_chunk:
                self._artifact_closed.add(key)
        return None


def canonical_json_bytes(payload: Mapping[str, Any]) -> bytes:
    """Serialize payload deterministically for HMAC signing."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _compute_hmac_hex(secret: bytes, timestamp: int, nonce: str, body_bytes: bytes) -> str:
    msg = f"{timestamp}.{nonce}.".encode("utf-8") + body_bytes
    return hmac.new(secret, msg, hashlib.sha256).hexdigest()


def build_a2a_signature_header(
    payload: Mapping[str, Any],
    key_id: str,
    secret: bytes,
    timestamp: Optional[int] = None,
    nonce: Optional[str] = None,
) -> str:
    """Build an X-A2A-Signature header string: t=<ts>,n=<nonce>,kid=<id>,v1=<hex>."""
    if not key_id or not secret:
        raise A2AGateError("key_id and secret must be non-empty.")
    ts = int(time.time()) if timestamp is None else int(timestamp)
    nc = nonce or secrets.token_hex(12)
    sig = _compute_hmac_hex(secret, ts, nc, canonical_json_bytes(payload))
    return f"t={ts},n={nc},kid={key_id},v1={sig}"


def parse_a2a_signature_header(header: str) -> Tuple[int, str, str, str]:
    """Parse X-A2A-Signature header into (timestamp, nonce, key_id, v1_hex)."""
    if not isinstance(header, str) or not header.strip():
        raise A2AGateError("Signature header must be a non-empty string.")
    parts: Dict[str, str] = {}
    for seg in header.split(","):
        if "=" not in seg:
            raise A2AGateError(f"Malformed signature header segment: {seg!r}")
        k, v = seg.split("=", 1)
        parts[k.strip()] = v.strip()
    for req in ("t", "n", "kid", "v1"):
        if not parts.get(req):
            raise A2AGateError(f"Signature header missing required field {req!r}.")
    try:
        ts = int(parts["t"])
    except ValueError as exc:
        raise A2AGateError("Signature timestamp 't' must be an integer.") from exc
    return ts, parts["n"], parts["kid"], parts["v1"].lower()


def _detect_event_kind(payload: Mapping[str, Any]) -> str:
    kind = str(payload.get("kind", ""))
    if kind in ("status-update", "TaskStatusUpdateEvent"):
        return "TaskStatusUpdateEvent"
    if kind in ("artifact-update", "TaskArtifactUpdateEvent"):
        return "TaskArtifactUpdateEvent"
    if "status" in payload and "taskId" in payload:
        return "TaskStatusUpdateEvent"
    if "artifact" in payload and "taskId" in payload:
        return "TaskArtifactUpdateEvent"
    raise A2AGateError("Payload is not a valid A2A TaskStatusUpdateEvent or TaskArtifactUpdateEvent.")


def verify_a2a_webhook(
    payload: Mapping[str, Any],
    signature_header: str,
    secrets: Mapping[str, bytes],
    nonce_cache: Optional[InMemoryNonceCache] = None,
    tracker: Optional[A2ATaskStateTracker] = None,
    policy: Optional[A2AWebhookPolicy] = None,
    now: Optional[int] = None,
) -> WebhookGateResult:
    """Verify A2A webhook signature, replay window, nonce uniqueness, and task lifecycle."""
    pol = policy or A2AWebhookPolicy()
    if not isinstance(payload, Mapping):
        raise A2AGateError("Webhook payload must be a JSON object.")
    task_id = str(payload.get("taskId", "")).strip()
    if not task_id:
        raise A2AGateError("Webhook payload missing 'taskId'.")
    event_kind = _detect_event_kind(payload)

    ts, nonce, key_id, provided_sig = parse_a2a_signature_header(signature_header)
    current_time = int(time.time()) if now is None else int(now)
    findings: List[WebhookFinding] = []

    if abs(current_time - ts) > pol.max_clock_skew_seconds:
        findings.append(WebhookFinding(
            code="REPLAY_WINDOW_EXCEEDED",
            severity="critical",
            message=f"Webhook timestamp skew {abs(current_time - ts)}s exceeds {pol.max_clock_skew_seconds}s.",
        ))

    secret = secrets.get(key_id)
    if not secret:
        findings.append(WebhookFinding(
            code="UNKNOWN_KEY_ID",
            severity="critical",
            message=f"Unknown signing key_id {key_id!r}.",
        ))
    else:
        expected = _compute_hmac_hex(secret, ts, nonce, canonical_json_bytes(payload))
        if not hmac.compare_digest(expected, provided_sig):
            findings.append(WebhookFinding(
                code="INVALID_HMAC_SIGNATURE",
                severity="critical",
                message="HMAC-SHA256 digest mismatch.",
            ))

    if nonce_cache is not None and not findings:
        if not nonce_cache.check_and_store(key_id, nonce, current_time, pol.nonce_ttl_seconds):
            findings.append(WebhookFinding(
                code="NONCE_REPLAYED",
                severity="critical",
                message=f"Webhook nonce {nonce!r} already consumed.",
            ))

    state_val: Optional[str] = tracker.current_state(task_id) if tracker is not None else None
    crypto_ok = len(findings) == 0

    if event_kind == "TaskStatusUpdateEvent":
        status_obj = payload.get("status")
        if not isinstance(status_obj, Mapping) or not status_obj.get("state"):
            raise A2AGateError("TaskStatusUpdateEvent requires 'status.state'.")
        next_state = str(status_obj["state"])
        state_val = next_state
        if bool(payload.get("final")) and next_state not in TERMINAL_STATES:
            findings.append(WebhookFinding(
                code="FINAL_FLAG_NON_TERMINAL",
                severity="high",
                message=f"Event marked final=true but state {next_state!r} is non-terminal.",
            ))
        if tracker is not None:
            f = tracker.validate_status(task_id, next_state, commit=crypto_ok)
            if f is not None:
                findings.append(f)
    else:
        artifact = payload.get("artifact")
        if not isinstance(artifact, Mapping) or not artifact.get("artifactId"):
            raise A2AGateError("TaskArtifactUpdateEvent requires 'artifact.artifactId'.")
        parts = artifact.get("parts")
        if not isinstance(parts, list) or len(parts) == 0:
            findings.append(WebhookFinding(
                code="EMPTY_ARTIFACT_PARTS",
                severity="high",
                message="Artifact update must include at least one content part.",
            ))
        if tracker is not None and pol.require_monotonic_artifact_chunks:
            f = tracker.validate_artifact_chunk(
                task_id=task_id,
                artifact_id=str(artifact["artifactId"]),
                append=bool(payload.get("append", False)),
                last_chunk=bool(payload.get("lastChunk", False)),
                allow_after_terminal=pol.allow_artifact_after_terminal,
                commit=crypto_ok,
            )
            if f is not None:
                findings.append(f)

    return WebhookGateResult(
        accepted=len(findings) == 0,
        event_kind=event_kind,
        task_id=task_id,
        state=state_val,
        key_id=key_id,
        findings=tuple(findings),
    )
