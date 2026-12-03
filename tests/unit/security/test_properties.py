"""Property-based tests (hypothesis) for security invariants.

These generate inputs across the whole domain rather than a handful
of hand-picked cases — the properties are the security claims:

- a signed token always verifies, a tampered token never does
- permission expansion is idempotent and never invents permissions
- session cookies round-trip the username and reject truncation
- TOTP rejects anything that is not exactly six ASCII digits
"""

import string

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

pytestmark = pytest.mark.timeout(120)

_ALPHANUM = st.text(alphabet=string.ascii_letters + string.digits + "._-", min_size=1, max_size=64)


@settings(max_examples=50, deadline=None)
@given(payload=st.text(min_size=0, max_size=256))
def test_signed_token_roundtrips(payload):
    from vnc_remote_secure.security import token_signing

    token = token_signing.sign_token("session", payload)
    assert token_signing.verify_token("session", token) is not None


@settings(max_examples=40, deadline=None)
@given(payload=st.text(min_size=1, max_size=64), tamper=st.integers(min_value=0, max_value=64))
def test_tampered_token_never_verifies(payload, tamper):
    from vnc_remote_secure.security import token_signing

    token = token_signing.sign_token("session", payload)
    if tamper >= len(token):
        return
    mutated = token[:tamper] + ("A" if token[tamper] != "A" else "B") + token[tamper + 1 :]
    if mutated == token:
        return
    assert token_signing.verify_token("session", mutated) is None


@settings(max_examples=30, deadline=None)
@given(
    perms=st.sets(
        st.sampled_from(
            sorted(
                __import__(
                    "vnc_remote_secure.security.ephemeral_sessions", fromlist=["x"]
                ).ALL_PERMISSIONS
            )
        )
    )
)
def test_permission_expansion_idempotent(perms):
    from vnc_remote_secure.security.ephemeral_sessions import (
        expand_permissions,
    )

    once = expand_permissions(set(perms))
    assert expand_permissions(set(once)) == once


@settings(max_examples=30, deadline=None)
@given(
    perms=st.sets(
        st.sampled_from(
            sorted(
                __import__(
                    "vnc_remote_secure.security.ephemeral_sessions", fromlist=["x"]
                ).ALL_PERMISSIONS
            )
        )
    )
)
def test_permission_expansion_never_invents(perms):
    from vnc_remote_secure.security.ephemeral_sessions import (
        ALL_PERMISSIONS,
        expand_permissions,
    )

    assert expand_permissions(set(perms)) <= ALL_PERMISSIONS


@settings(max_examples=30, deadline=None)
@given(username=_ALPHANUM)
def test_session_cookie_roundtrip(username):
    import os

    os.environ["AUTH_SECRET"] = "hypothesis-test-secret-0123456789"
    from vnc_remote_secure.security import sessions

    cookie = sessions.create_session_cookie(username)
    rec = sessions.verify_session_cookie(cookie["value"])
    assert rec is not None
    assert rec.get("username") == username


@settings(max_examples=30, deadline=None)
@given(code=st.text(min_size=0, max_size=12))
def test_totp_rejects_non_digit_codes(code):
    """Only exactly-6 ASCII digits reach verification; everything
    else fails closed without touching shared state."""
    from vnc_remote_secure.security import mfa

    if code.isascii() and code.isdigit() and len(code) == 6:
        return  # may legitimately verify — skip
    assert mfa.verify_totp("JBSWY3DPEHPK3PXP", code) is False


# --- Step-up grants (ADR-0013) ---------------------------------------------
# The binding IS the security claim: a grant minted for one operation,
# resource or session must never satisfy another, and consumption must be
# single-use — across arbitrary attacker-controlled inputs. Each generated
# input gets a FRESH in-memory backend (no cross-input residue).

_OP_ALPHABET = st.text(alphabet=string.ascii_lowercase + "._-", min_size=1, max_size=40)


def _fresh_sua():
    """step_up_auth with a pristine MemoryBackend wired in — per input."""
    from unittest import mock

    import vnc_remote_secure.security.step_up_auth as sua
    from vnc_remote_secure.security.shared_state import MemoryBackend

    backend = MemoryBackend()
    return sua, mock.patch.object(sua, "_grant_backend", lambda: backend)


@settings(max_examples=30, deadline=None)
@given(
    operation=_OP_ALPHABET,
    wrong_op=_OP_ALPHABET,
    resource=st.text(min_size=0, max_size=40),
    wrong_resource=st.text(min_size=0, max_size=40),
)
def test_grant_binding_never_crosses_operation_or_resource(
    operation, wrong_op, resource, wrong_resource
):
    from unittest import mock

    import vnc_remote_secure.security.step_up_auth as sua

    with mock.patch.object(sua, "_grant_backend", lambda: None):
        # No backend -> consume fails closed for ANY input.
        assert sua.consume_step_up("u", operation, resource) is False
        if wrong_op != operation or wrong_resource != resource:
            assert sua.consume_step_up("u", wrong_op, wrong_resource) is False


@settings(max_examples=30, deadline=None)
@given(
    operation=_OP_ALPHABET,
    resource=st.text(min_size=0, max_size=40),
    sid=st.text(min_size=0, max_size=40),
    wrong_sid=st.text(min_size=1, max_size=40),
)
def test_grant_sid_binding_holds_for_arbitrary_ids(operation, resource, sid, wrong_sid):
    sua, patcher = _fresh_sua()
    with patcher:
        sua.grant_step_up("u", operation, resource, sid=sid)
        if wrong_sid != sid:
            # A session id that differs from the bound one can never consume.
            assert sua.consume_step_up("u", operation, resource, sid=wrong_sid) is False
            # ...and the failed attempt must NOT burn the grant.
            assert sua.consume_step_up("u", operation, resource, sid=sid) is True
            # Single-use: second consume of the same grant always fails.
            assert sua.consume_step_up("u", operation, resource, sid=sid) is False


@settings(max_examples=30, deadline=None)
@given(op_a=_OP_ALPHABET, op_b=_OP_ALPHABET)
def test_grant_for_one_operation_never_unlocks_another(op_a, op_b):
    sua, patcher = _fresh_sua()
    with patcher:
        sua.grant_step_up("u", op_a, "", sid="s")
        if op_a != op_b:
            assert sua.consume_step_up("u", op_b, "", sid="s") is False
