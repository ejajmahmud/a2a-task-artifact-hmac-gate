"""A2A Task Artifact HMAC Gate: verifies A2A push webhook signatures, nonces, and task FSM."""
from .core import (
    A2AGateError,
    A2ATaskStateTracker,
    A2AWebhookPolicy,
    InMemoryNonceCache,
    WebhookFinding,
    WebhookGateResult,
    build_a2a_signature_header,
    canonical_json_bytes,
    verify_a2a_webhook,
)

__version__ = "0.1.0"
__all__ = [
    "A2AGateError",
    "A2ATaskStateTracker",
    "A2AWebhookPolicy",
    "InMemoryNonceCache",
    "WebhookFinding",
    "WebhookGateResult",
    "build_a2a_signature_header",
    "canonical_json_bytes",
    "verify_a2a_webhook",
]
