"""Authorization & scope enforcement.

Central safety gate. ACTIVE operations (network requests, nuclei, any write/exploit)
must pass ALL of:
  1. target.authorized is True  (operator asserted authorization for this asset)
  2. the concrete host/path is inside target.scope (allowlist)
  3. an operator-approval callback returns True for the specific action

PASSIVE operations (analyzing provided files, responses, source) do not require approval.
Nothing here performs I/O; it only decides whether an action is permitted.
"""
from __future__ import annotations

import fnmatch
from urllib.parse import urlparse

from .models import Target


class AuthorizationError(PermissionError):
    pass


def _host_of(target_str: str) -> str:
    if "://" in target_str:
        return urlparse(target_str).hostname or ""
    return target_str.split("/")[0]


def in_scope(target: Target, concrete: str) -> bool:
    """True if `concrete` (a url/host/path) matches an allowlist glob in target.scope."""
    host = _host_of(concrete)
    for pat in target.scope:
        if fnmatch.fnmatch(host, pat) or fnmatch.fnmatch(concrete, pat):
            return True
    return False


class Authorizer:
    """Gatekeeper for active actions. `approve` is an operator callback -> bool."""

    def __init__(self, approve=None, *, require_approval: bool = True):
        # Default: deny-by-default. No approver => active actions are refused.
        self._approve = approve
        self._require_approval = require_approval

    def check_active(self, target: Target, concrete: str, action: str) -> None:
        if not target.authorized:
            raise AuthorizationError(
                f"target '{target.name}' is not marked authorized; refusing active action '{action}'")
        if not in_scope(target, concrete):
            raise AuthorizationError(
                f"'{concrete}' is out of scope for '{target.name}'; refusing '{action}'")
        if self._require_approval:
            ok = bool(self._approve and self._approve(target, concrete, action))
            if not ok:
                raise AuthorizationError(
                    f"operator approval required and not granted for '{action}' on '{concrete}'")

    def allows_active(self, target: Target, concrete: str, action: str) -> bool:
        try:
            self.check_active(target, concrete, action)
            return True
        except AuthorizationError:
            return False
