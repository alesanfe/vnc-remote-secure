"""Step-up authentication for sensitive actions.

Certain actions require a recent authentication, not just a valid
session. This module tracks when each user last authenticated and
provides helpers to enforce step-up auth for sensitive actions.

Sensitive actions that require step-up auth (the enforced set — see
``SENSITIVE_ACTIONS``):
- Opening a terminal (WebSocket open).
- Creating an admin user.
- Deleting an admin user.

Other sensitive operations (disabling TLS, changing the security
profile, rotating secrets, modifying the firewall, creating a support
session) are CLI-only surfaces where the operator already holds a
local shell — a web-session step-up has no enforcement point there.

Usage:
    from vnc_remote_secure.security.step_up_auth import (
        record_auth_time,
        needs_step_up,
    )

    # After successful login or MFA:
    record_auth_time(username)

    # Before a sensitive action:
    if needs_step_up(username, max_age_seconds=300):
        return error_json('Re-authentication required', 403)
"""

import hashlib
import json
import logging
import secrets
import threading
import time

logger = logging.getLogger(__name__)

# Actions that require step-up authentication. This set contains only
# actions that actually have a runtime enforcement point — every entry
# has a ``require_step_up`` call site:
#   open_terminal  -> services/terminal.py WebSocket open
#   create_admin   -> /api/v1/system-users POST (engine use case)
#   delete_admin   -> /api/v1/system-users/{u} DELETE (engine use case)
#
# The remaining sensitive operations (disable_tls, change_profile,
# rotate_secrets, modify_firewall, view_audit_log, session creation)
# are CLI-only: the operator already holds a local shell, so a web
# session step-up has no enforcement surface there. ``file_transfer``
# has no implementation at all.
SENSITIVE_ACTIONS: set[str] = {
    "open_terminal",
    "create_admin",
    "delete_admin",
    # Passkey lifecycle — registration binds a new auth factor,
    # revocation removes one; both need a recent authentication.
    "webauthn_register",
    "webauthn_revoke",
}


class StepUpAuthManager:
    """Tracks recent authentication times for step-up auth.

    Auth times live in the shared-state backend so a login
    recorded by the user-UI process satisfies step-up checks in
    the terminal process — a purely in-memory dict would make
    every cross-process sensitive action report "never
    authenticated" and reject (the F-018 class of bug).
    """

    _NS = "step_up_auth_times"

    def __init__(self, default_max_age: int = 300):
        self._auth_times: dict[str, float] = {}  # process-local cache
        self._lock = threading.Lock()
        self.default_max_age = default_max_age

    def _backend_get(self, username: str) -> float | None:
        """Read the auth time from the shared backend."""
        try:
            from vnc_remote_secure.security.shared_state import get_backend

            val = get_backend().get(self._NS, username)
            return float(val) if val is not None else None
        except Exception:  # noqa: BLE001 - backend must not break auth
            return self._auth_times.get(username)

    def record_auth_time(self, username: str, auth_time: float | None = None):
        """Record that a user has authenticated.

        Args:
            username: The user who authenticated.
            auth_time: Timestamp of authentication (default: now).
        """
        ts = auth_time or time.time()
        with self._lock:
            self._auth_times[username] = ts
        try:
            from vnc_remote_secure.security.shared_state import get_backend

            # TTL 24h — auth records are useless past any session lifetime.
            get_backend().set_ttl(self._NS, username, ts, 86400)
        except Exception:  # noqa: BLE001
            pass
        logger.debug("Step-up auth recorded for user: %s", username)

    def needs_step_up(self, username: str, max_age: int | None = None) -> bool:
        """Check if a user needs to re-authenticate.

        Args:
            username: The user to check.
            max_age: Max age in seconds (default: self.default_max_age).

        Returns:
            True if the user needs to re-authenticate (or has never
            authenticated), False if they have a recent authentication.
        """
        age = max_age if max_age is not None else self.default_max_age
        last_auth = self._backend_get(username)
        if last_auth is None:
            return True  # Never authenticated
        now = time.time()
        if last_auth > now:
            # A future timestamp (clock set forward, or a shared-state
            # row written by a tampering process) must NOT satisfy the
            # re-auth requirement — fail closed.
            logger.warning(
                "Step-up auth timestamp for %s is in the future "
                "(%.0f > %.0f) — treating as missing",
                username,
                last_auth,
                now,
            )
            return True
        return (now - last_auth) > age

    def get_auth_age(self, username: str) -> float | None:
        """Return the age (seconds) of the last authentication.

        Returns None if the user has never authenticated.
        """
        last_auth = self._backend_get(username)
        if last_auth is None:
            return None
        return time.time() - last_auth

    def clear(self, username: str | None = None):
        """Clear auth time for a user (or all users if None)."""
        with self._lock:
            if username:
                self._auth_times.pop(username, None)
            else:
                self._auth_times.clear()
        try:
            from vnc_remote_secure.security.shared_state import get_backend

            backend = get_backend()
            if username:
                backend.delete(self._NS, username)
            else:
                for key in backend.list_keys(self._NS):
                    backend.delete(self._NS, key)
        except Exception:  # noqa: BLE001
            pass

    def cleanup(self, max_age: int = 3600):
        """Remove stale auth records older than max_age."""
        with self._lock:
            cutoff = time.time() - max_age
            stale = [u for u, t in self._auth_times.items() if t < cutoff]
            for u in stale:
                del self._auth_times[u]


# ---------------------------------------------------------------------------
# Operation-bound step-up grants
#
# A bare "recently authenticated" flag is enough for read-side gates,
# but destructive operations need more: the re-authentication must be
# bound to THIS operation on THIS resource from THIS session, and it
# must die after one use. A grant minted to preview a diff must not
# be reusable to rotate a secret or restore a different backup.
#
# Model:
#   POST /api/v1/step-up {password, operation, resource}
#       -> grant_step_up(user, op, resource, sid)      (stores, TTL)
#   handler for the op calls
#       consume_step_up(user, op, resource, sid)        (single-use)
# ---------------------------------------------------------------------------
_GRANT_NS = "step_up_grants"
_CONSUMED_NS = "step_up_consumed"
GRANT_TTL_SECONDS = 120  # long enough for one wizard step — no more


def _grant_backend():
    try:
        from vnc_remote_secure.security.shared_state import get_backend

        return get_backend()
    except Exception:  # noqa: BLE001
        return None


def _resource_hash(resource: str) -> str:
    """Bind a grant to a resource without storing the raw name —
    backup filenames and secret names are enumeration-sensitive."""
    return hashlib.sha256(resource.encode("utf-8")).hexdigest()[:16]


def _grant_key(username: str, operation: str, resource: str) -> str:
    return "\x00".join((username, operation, _resource_hash(resource)))


def grant_step_up(username: str, operation: str, resource: str = "", sid: str = "") -> str:
    """Record a bound step-up grant; returns the grant nonce.

    ``operation`` is the catalog operation id (``backup.restore``);
    ``resource`` binds the grant to a concrete target (backup name,
    secret name, lifecycle action) — '' means the operation is
    resource-less. ``sid`` binds the grant to the operator session so
    a grant minted in one session cannot satisfy another."""
    nonce = secrets.token_hex(16)
    # sid is stored verbatim — NEVER coerced to None: a grant minted
    # while session resolution failed ('') must not silently become
    # unbound, or it would be consumable from every other session.
    # consume_step_up compares equality, so '' only matches ''.
    payload = {
        "nonce": nonce,
        "sid": sid,
        "issued_at": time.time(),
    }
    be = _grant_backend()
    if be is not None:
        be.set_ttl(
            _GRANT_NS,
            _grant_key(username, operation, resource),
            json.dumps(payload),
            GRANT_TTL_SECONDS,
        )
        _metric("vnc_remote_stepup_grants_created_total")
    return nonce


def _metric(name: str, labels: str = ""):
    """Best-effort counter bump — metrics must never break auth."""
    try:
        from vnc_remote_secure.monitoring.prometheus import inc_counter

        inc_counter(name, labels)
    except Exception:  # noqa: BLE001
        pass


def _deny(reason: str) -> bool:
    _metric("vnc_remote_stepup_grants_denied_total", f"reason={reason}")
    return False


def consume_step_up(username: str, operation: str, resource: str = "", sid: str = "") -> bool:
    """Consume a bound grant — single-use, expiry enforced by the
    backend TTL. Returns True iff a matching grant existed and was
    unused.

    Two callers racing on the same grant cannot both succeed: the
    consumed-marker is written with ``set_if_absent`` (atomic CAS in
    every backend) before the grant row is removed."""
    be = _grant_backend()
    if be is None:
        return _deny("no_backend")
    key = _grant_key(username, operation, resource)
    try:
        raw = be.get(_GRANT_NS, key)
        if raw is None:
            return _deny("no_grant")
        payload = json.loads(raw)
        # A payload without a sid key is malformed — minting always
        # writes it — or a legacy unbound grant (sid null). Either way
        # fail closed: 'or ""' normalizes null so it never matches a
        # real sid, and a missing key denies outright.
        if "sid" not in payload or payload["sid"] is None:
            return _deny("sid_mismatch")
        grant_sid = payload["sid"]
        if grant_sid != sid:
            # Bound to a different operator session — deny. A caller
            # presenting NO sid must not satisfy a bound grant either:
            # requiring equality keeps the binding meaningful when a
            # transport fails to resolve the cookie.
            return _deny("sid_mismatch")
        nonce = payload.get("nonce", "")
        if not be.set_if_absent(_CONSUMED_NS, nonce, username, GRANT_TTL_SECONDS):
            return _deny("already_consumed")  # racing request won
        be.delete(_GRANT_NS, key)
        _metric("vnc_remote_stepup_grants_consumed_total")
        return True
    except Exception:  # noqa: BLE001 - fail closed
        logger.debug("step-up grant consume failed", exc_info=True)
        return _deny("error")


def pending_step_up(username: str, operation: str, resource: str = "") -> bool:
    """True when a grant exists but has not been consumed — lets the
    UI distinguish 'needs re-auth' from 'grant pending'."""
    be = _grant_backend()
    if be is None:
        return False
    try:
        return be.get(_GRANT_NS, _grant_key(username, operation, resource)) is not None
    except Exception:  # noqa: BLE001
        return False


# Global singleton.
_manager: StepUpAuthManager | None = None


def get_step_up_manager() -> StepUpAuthManager:
    """Return the process-wide step-up auth manager."""
    global _manager
    if _manager is None:
        _manager = StepUpAuthManager()
    return _manager


def record_auth_time(username: str, auth_time: float | None = None):
    """Record that a user has authenticated (convenience function)."""
    get_step_up_manager().record_auth_time(username, auth_time)


def needs_step_up(username: str, max_age: int | None = None) -> bool:
    """Check if a user needs step-up auth (convenience function)."""
    return get_step_up_manager().needs_step_up(username, max_age)


def require_step_up(username: str, action: str, max_age: int | None = None) -> str | None:
    """Check if a sensitive action requires step-up auth.

    Args:
        username: The user performing the action.
        action: The action being performed (must be in SENSITIVE_ACTIONS).
        max_age: Max age for step-up auth validity.

    Returns:
        None if the action is allowed, or an error message if
        step-up auth is required.
    """
    if action not in SENSITIVE_ACTIONS:
        return None  # Not a sensitive action

    if needs_step_up(username, max_age):
        logger.warning("Step-up auth required for user %s on action %s", username, action)
        return (
            f"Re-authentication required for action: {action}. "
            "Please log in again or provide MFA."
        )
    return None
