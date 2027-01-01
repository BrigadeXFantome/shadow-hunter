#!/usr/bin/env python3
"""Side-effect-free host probing and execution-profile selection (ADR-0025)."""

from __future__ import annotations

import os
import re
import sys
from dataclasses import dataclass
from typing import Any, Dict, Mapping, Optional, Tuple

PROFILE_ISOLATED = "isolated"
PROFILE_LOCAL_CONSTRAINED = "local_constrained"
PROFILE_AUTO = "auto"
PROFILE_REMOTE = "remote"
EXECUTION_PROFILES = (
    PROFILE_ISOLATED,
    PROFILE_LOCAL_CONSTRAINED,
    PROFILE_AUTO,
    PROFILE_REMOTE,
)

ASSURANCE_OS_ISOLATED = "os-isolated"
ASSURANCE_NON_SANDBOXED = "non-sandboxed"
ASSURANCE_UNAVAILABLE = "unavailable"

LOCAL_BACKEND_NAME = "local-process-group"
ISOLATED_BACKEND_NAME = "isolated-container"
REMOTE_BACKEND_NAME = "remote-deferred"
ISOLATED_RUNTIME_ENV = "PENTX_ISOLATED_RUNTIME"
ISOLATED_IMAGE_ENV = "PENTX_ISOLATED_IMAGE"
SUPPORTED_ISOLATED_RUNTIMES = ("podman", "docker")
_DIGEST_IMAGE_RE = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9._/:+-]*@sha256:[0-9a-f]{64}$"
)


class ExecutionProfileError(ValueError):
    """Raised when an execution profile request is invalid."""


class ExecutionProfileUnavailable(ExecutionProfileError):
    """Raised when a requested execution profile cannot be enforced."""


@dataclass(frozen=True)
class HostCapabilities:
    """Read-only host facts collected without spawning a process."""

    platform: str
    termux: bool
    proot: bool
    container_runtime: str
    local_backend_available: bool
    isolated_backend_available: bool
    remote_backend_available: bool
    reasons: Tuple[str, ...] = ()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "platform": self.platform,
            "termux": self.termux,
            "proot": self.proot,
            "container_runtime": self.container_runtime,
            "local_backend_available": self.local_backend_available,
            "isolated_backend_available": self.isolated_backend_available,
            "remote_backend_available": self.remote_backend_available,
            "reasons": list(self.reasons),
        }


@dataclass(frozen=True)
class ExecutionSelection:
    """One immutable profile decision made once at mission start."""

    requested_profile: str
    selected_profile: str
    backend_name: str
    assurance: str
    reason: str
    capabilities: HostCapabilities

    @property
    def profile(self) -> str:
        return self.selected_profile

    @property
    def sandboxed(self) -> bool:
        return (
            self.selected_profile == PROFILE_ISOLATED
            and self.assurance == ASSURANCE_OS_ISOLATED
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "requested_profile": self.requested_profile,
            "selected_profile": self.selected_profile,
            "backend_name": self.backend_name,
            "assurance": self.assurance,
            "sandboxed": self.sandboxed,
            "reason": self.reason,
            "capabilities": self.capabilities.to_dict(),
        }


def _find_executable(name: str, env: Mapping[str, str], search_path: Optional[str]) -> str:
    raw_path = str(env.get("PATH", "") if search_path is None else search_path)
    if not raw_path:
        return ""
    for entry in raw_path.split(os.pathsep):
        if not entry:
            continue
        candidate = os.path.join(entry, name)
        try:
            if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
                return candidate
        except OSError:
            continue
    return ""


def probe_host_capabilities(
    *,
    environ: Optional[Mapping[str, str]] = None,
    platform: Optional[str] = None,
    search_path: Optional[str] = None,
) -> HostCapabilities:
    """Probe host facts without running commands or mutating the host.

    Isolated execution requires explicit operator approval via a supported
    runtime name and a digest-pinned image, plus availability of that runtime
    binary. The backend still verifies rootless/cgroup/seccomp/LSM properties
    before starting any container and fails closed if verification fails.
    """

    env = os.environ if environ is None else environ
    host_platform = sys.platform if platform is None else str(platform)
    prefix = str(env.get("PREFIX", "") or "")
    termux = bool(env.get("TERMUX_VERSION")) or prefix.startswith(
        "/data/data/com.termux"
    )
    proot = bool(
        env.get("PROOT_TMP_DIR")
        or env.get("PROOT_LOADER")
        or env.get("PROOT_NO_SECCOMP")
        or _find_executable("proot", env, search_path)
    )
    container_runtime = ""
    for candidate in ("docker", "podman"):
        if _find_executable(candidate, env, search_path):
            container_runtime = candidate
            break

    approved_runtime = str(env.get(ISOLATED_RUNTIME_ENV, "") or "").strip().lower()
    approved_image = str(env.get(ISOLATED_IMAGE_ENV, "") or "").strip()
    runtime_valid = approved_runtime in SUPPORTED_ISOLATED_RUNTIMES
    image_valid = bool(approved_image) and _DIGEST_IMAGE_RE.fullmatch(
        approved_image
    ) is not None
    approval_configured = runtime_valid and image_valid
    approved_binary = (
        _find_executable(approved_runtime, env, search_path)
        if approval_configured
        else ""
    )
    isolated_available = (
        not termux
        and not proot
        and approval_configured
        and bool(approved_binary)
    )
    reasons = []
    if not isolated_available:
        if termux or proot:
            reasons.append(
                "isolated execution is unavailable on Termux/PRoot; "
                "local_constrained remains non-sandboxed"
            )
        elif not approval_configured:
            reasons.append(
                "isolated execution requires explicit approved "
                "PENTX_ISOLATED_RUNTIME (podman/docker) and digest-pinned "
                "PENTX_ISOLATED_IMAGE"
            )
        elif not approved_binary:
            reasons.append(
                f"approved container runtime '{approved_runtime}' binary is not available"
            )
        else:
            reasons.append(
                "isolated container runtime is not verified or approved"
            )
    if container_runtime and not isolated_available and approval_configured:
        reasons.append(
            f"{container_runtime} binary detected but isolated runtime verification failed"
        )
    reasons.append("remote execution backend is deferred")
    return HostCapabilities(
        platform=host_platform,
        termux=termux,
        proot=proot,
        container_runtime=container_runtime,
        local_backend_available=True,
        isolated_backend_available=isolated_available,
        remote_backend_available=False,
        reasons=tuple(reasons),
    )


def select_execution_profile(
    requested_profile: Any = PROFILE_AUTO,
    capabilities: Optional[HostCapabilities] = None,
) -> ExecutionSelection:
    """Resolve an execution profile once; never silently downgrade."""

    requested = PROFILE_AUTO if requested_profile in (None, "") else str(requested_profile)
    requested = requested.strip().lower()
    if requested not in EXECUTION_PROFILES:
        raise ExecutionProfileError(
            f"unknown execution profile {requested_profile!r}; "
            f"expected one of {', '.join(EXECUTION_PROFILES)}"
        )
    caps = capabilities or probe_host_capabilities()
    unavailable = "; ".join(caps.reasons) or "capability probe reported unavailable"

    if requested == PROFILE_ISOLATED:
        if not caps.isolated_backend_available:
            raise ExecutionProfileUnavailable(
                "execution profile 'isolated' is unavailable: "
                f"{unavailable}; refusing fallback to local_constrained"
            )
        return ExecutionSelection(
            requested_profile=requested,
            selected_profile=PROFILE_ISOLATED,
            backend_name=ISOLATED_BACKEND_NAME,
            assurance=ASSURANCE_OS_ISOLATED,
            reason="explicit isolated execution profile selected",
            capabilities=caps,
        )

    if requested == PROFILE_REMOTE:
        if not caps.remote_backend_available:
            raise ExecutionProfileUnavailable(
                "execution profile 'remote' is unavailable: "
                f"{unavailable}; refusing fallback to local_constrained"
            )
        return ExecutionSelection(
            requested_profile=requested,
            selected_profile=PROFILE_REMOTE,
            backend_name=REMOTE_BACKEND_NAME,
            assurance=ASSURANCE_OS_ISOLATED,
            reason="explicit remote execution profile selected",
            capabilities=caps,
        )

    if requested == PROFILE_LOCAL_CONSTRAINED:
        if not caps.local_backend_available:
            raise ExecutionProfileUnavailable(
                "execution profile 'local_constrained' is unavailable: "
                f"{unavailable}"
            )
        return ExecutionSelection(
            requested_profile=requested,
            selected_profile=PROFILE_LOCAL_CONSTRAINED,
            backend_name=LOCAL_BACKEND_NAME,
            assurance=ASSURANCE_NON_SANDBOXED,
            reason=(
                "explicit local_constrained profile selected; host-local "
                "execution is not a sandbox and has no silent fallback"
            ),
            capabilities=caps,
        )

    if caps.isolated_backend_available:
        return ExecutionSelection(
            requested_profile=requested,
            selected_profile=PROFILE_ISOLATED,
            backend_name=ISOLATED_BACKEND_NAME,
            assurance=ASSURANCE_OS_ISOLATED,
            reason="auto selected the available isolated execution backend",
            capabilities=caps,
        )
    if caps.local_backend_available:
        return ExecutionSelection(
            requested_profile=requested,
            selected_profile=PROFILE_LOCAL_CONSTRAINED,
            backend_name=LOCAL_BACKEND_NAME,
            assurance=ASSURANCE_NON_SANDBOXED,
            reason=(
                "auto selected local_constrained because isolated is unavailable; "
                "local_constrained is non-sandboxed and fixed for the mission"
            ),
            capabilities=caps,
        )
    raise ExecutionProfileUnavailable(
        f"no execution profile is available: {unavailable}"
    )


__all__ = [
    "ASSURANCE_NON_SANDBOXED",
    "ASSURANCE_OS_ISOLATED",
    "ASSURANCE_UNAVAILABLE",
    "EXECUTION_PROFILES",
    "ExecutionProfileError",
    "ExecutionProfileUnavailable",
    "ExecutionSelection",
    "HostCapabilities",
    "ISOLATED_BACKEND_NAME",
    "LOCAL_BACKEND_NAME",
    "PROFILE_AUTO",
    "PROFILE_ISOLATED",
    "PROFILE_LOCAL_CONSTRAINED",
    "PROFILE_REMOTE",
    "REMOTE_BACKEND_NAME",
    "probe_host_capabilities",
    "select_execution_profile",
]
