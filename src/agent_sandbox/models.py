"""Shared data model: the capability vocabulary, a tool's declared
requirements, its resource budget, and the result handed back to a caller."""
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, FrozenSet, Optional, Tuple


class Capability(str, Enum):
    """The only three things a tool can be granted. Anything a tool tries to
    do that isn't covered by one of these -- reading/writing outside its
    declared filesystem allowlist, opening a socket without NETWORK -- is
    denied inside the sandboxed subprocess before the underlying syscall
    wrapper runs. See guards.py."""

    FS_READ = "fs_read"
    FS_WRITE = "fs_write"
    NETWORK = "network"


@dataclass(frozen=True)
class ResourceLimits:
    """Per-call resource budget. Defaults are deliberately tight: this is a
    budget for one short tool invocation, not a general-purpose process."""

    cpu_seconds: int = 2
    memory_mb: int = 64
    wall_clock_seconds: float = 3.0
    max_nproc_headroom: int = 4
    max_fsize_mb: int = 10
    max_nofile: int = 64
    max_output_bytes: int = 1_000_000


@dataclass(frozen=True)
class ToolSpec:
    """A tool's static declaration: what it's allowed to touch and how much
    of the machine it's allowed to use. Registered once, per process type,
    in registry.py -- a tool cannot change its own declared capabilities at
    call time."""

    name: str
    capabilities: FrozenSet[Capability]
    fs_allowlist: Tuple[str, ...] = ()
    limits: ResourceLimits = field(default_factory=ResourceLimits)
    description: str = ""


@dataclass
class ToolCallResult:
    """What the sandbox hands back to the agent loop for every call, success
    or failure. `status` is always one of: ok, tool_error, capability_denied,
    timeout, memory_limit_exceeded, cpu_limit_exceeded, fsize_limit_exceeded,
    killed, sandbox_error."""

    call_id: str
    tool_name: str
    status: str
    output: Optional[Any]
    error: Optional[str]
    duration_ms: float
    input_hash: str
    output_hash: str
    truncated: bool = False
