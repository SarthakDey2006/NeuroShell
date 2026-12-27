"""Single-use typed approval tokens bound to canonical SHA-256 operation digests."""

from __future__ import annotations

import hashlib
import json
import os
import re
import threading
import time
import uuid
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Callable, Mapping

from download_manager.models import ApprovalAction, ApprovalError


TokenApproveFn = Callable[[str, str], bool]  # (required_token, preview_text) -> bool

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_MAX_TRACKED_REQUESTS = 1024


def _canonicalize(value: Any) -> Any:
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, (Path, os.PathLike)):
        return os.fspath(value)
    if isinstance(value, Mapping):
        return {str(k): _canonicalize(v) for k, v in sorted(value.items(), key=lambda kv: str(kv[0]))}
    if isinstance(value, (list, tuple)):
        return [_canonicalize(item) for item in value]
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)


def compute_approval_digest(action: ApprovalAction | str, params: Mapping[str, Any]) -> str:
    """Compute canonical SHA-256 binding digest over approval action and exact parameters."""
    action_str = action.value if isinstance(action, ApprovalAction) else str(action)
    payload = {
        "action": action_str,
        "params": _canonicalize(dict(params)),
    }
    raw = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class ApprovalTokenRequest:
    action: ApprovalAction
    target_summary: str
    binding_digest: str
    preview_text: str
    created_at: float
    request_id: str = field(default_factory=lambda: uuid.uuid4().hex)


@dataclass
class _ApprovalState:
    request_id: str
    action: ApprovalAction
    binding_digest: str
    created_at: float
    used: bool = False
    rejected: bool = False


class SingleUseApprovalManager:
    """Thread-safe manager enforcing canonical digest binding, TTL, and single-use approvals."""

    def __init__(
        self,
        *,
        ttl_seconds: float = 300.0,
        clock_fn: Callable[[], float] | None = None,
    ) -> None:
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be positive.")
        self._ttl_seconds = float(ttl_seconds)
        self._clock_fn: Callable[[], float] = clock_fn or time.monotonic
        self._lock = threading.RLock()
        self._states: dict[str, _ApprovalState] = {}

    @property
    def ttl_seconds(self) -> float:
        return self._ttl_seconds

    def _prune_if_needed(self, now: float) -> None:
        if len(self._states) <= _MAX_TRACKED_REQUESTS:
            return
        # Evict oldest expired or already-finalized entries first.
        removable = [
            rid
            for rid, st in self._states.items()
            if st.used or st.rejected or (now - st.created_at) > self._ttl_seconds
        ]
        for rid in removable[: len(self._states) - (_MAX_TRACKED_REQUESTS // 2)]:
            self._states.pop(rid, None)
        while len(self._states) > _MAX_TRACKED_REQUESTS:
            oldest_key = next(iter(self._states))
            self._states.pop(oldest_key, None)

    def create_request(
        self,
        action: ApprovalAction,
        target_summary: str,
        params: Mapping[str, Any],
        preview_text: str,
    ) -> ApprovalTokenRequest:
        """Create and register a single-use approval request bound to exact operation parameters."""
        if not isinstance(action, ApprovalAction):
            raise ApprovalError(f"Unsupported approval action: {action!r}")
        digest = compute_approval_digest(action, params)
        with self._lock:
            now = float(self._clock_fn())
            self._prune_if_needed(now)
            req = ApprovalTokenRequest(
                action=action,
                target_summary=target_summary,
                binding_digest=digest,
                preview_text=preview_text,
                created_at=now,
            )
            self._states[req.request_id] = _ApprovalState(
                request_id=req.request_id,
                action=req.action,
                binding_digest=req.binding_digest,
                created_at=req.created_at,
            )
            return req

    def authorize(
        self,
        request: ApprovalTokenRequest,
        approve_token_fn: TokenApproveFn | None,
        *,
        expected_digest: str | None = None,
        expected_action: ApprovalAction | None = None,
        params: Mapping[str, Any] | None = None,
    ) -> bool:
        """Verify binding, freshness, and single-use status, then invoke approve_token_fn.

        Returns False cleanly when the user declines/cancels (marking request rejected).
        Raises ApprovalError on replay, parameter/digest mismatch, tampering, or expiry.
        """
        if not isinstance(request, ApprovalTokenRequest):
            raise ApprovalError("Invalid approval request object.")
        if not isinstance(request.action, ApprovalAction):
            raise ApprovalError("Invalid approval action.")
        if not isinstance(request.binding_digest, str) or not _HEX64_RE.fullmatch(request.binding_digest):
            raise ApprovalError("Approval request has an invalid binding digest.")
        if expected_action is not None and request.action != expected_action:
            raise ApprovalError(
                f"Approval action mismatch: expected {expected_action.value}, got {request.action.value}."
            )
        if expected_digest is not None and request.binding_digest != expected_digest:
            raise ApprovalError("Approval binding digest mismatch; operation parameters changed since preview.")
        if params is not None:
            recomputed = compute_approval_digest(request.action, params)
            if recomputed != request.binding_digest:
                raise ApprovalError("Operation parameters changed after approval preview; approval invalidated.")

        with self._lock:
            now = float(self._clock_fn())
            state = self._states.get(request.request_id)
            if state is not None:
                if state.used:
                    raise ApprovalError("Approval token has already been consumed; generate a new preview.")
                if state.rejected:
                    raise ApprovalError("Approval request was previously rejected; generate a new preview.")
                if state.binding_digest != request.binding_digest or state.action != request.action:
                    raise ApprovalError("Approval request tampered; binding digest or action mismatch.")
            else:
                state = _ApprovalState(
                    request_id=request.request_id,
                    action=request.action,
                    binding_digest=request.binding_digest,
                    created_at=float(request.created_at),
                )
                self._states[request.request_id] = state

            age = now - state.created_at
            if age < -1e-6 or age > self._ttl_seconds:
                raise ApprovalError("Approval request has expired; generate a new preview.")

            if approve_token_fn is None:
                state.rejected = True
                return False

            approved = approve_token_fn(request.action.value, request.preview_text)
            if approved is not True:
                state.rejected = True
                return False

            post_age = float(self._clock_fn()) - state.created_at
            if post_age < -1e-6 or post_age > self._ttl_seconds:
                state.rejected = True
                raise ApprovalError("Approval request expired before confirmation completed; generate a new preview.")

            state.used = True
            self._prune_if_needed(now)
            return True
