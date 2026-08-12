"""Application-level capability guards installed inside the sandboxed
subprocess, before any tool code runs.

Threat model note (see README for the full discussion): these are NOT a
kernel security boundary. There is no seccomp, no Landlock, no container or
microVM available on this host (no root, no Docker/Firecracker/gVisor). What
IS real: every attempt to open a file or construct a socket that goes through
Python's standard `open()` / `os.open()` / `socket.socket()` -- which is what
essentially all agent-generated tool code uses -- is intercepted here and
checked against the capabilities actually declared for this call *before* the
underlying OS call happens. A tool that reaches for raw ctypes/FFI syscalls
could bypass this; that gap is the honest reason production deployments of
this pattern still want a real container/microVM boundary underneath it.
"""
import builtins
import io
import os
import socket
from typing import FrozenSet, Sequence

from .models import Capability


class CapabilityDenied(PermissionError):
    """Raised inside the sandboxed subprocess when a tool attempts an action
    outside its declared capabilities or filesystem allowlist."""


_real_open = builtins.open
_real_os_open = os.open
_real_socket_init = socket.socket.__init__


def _resolve_allowlist(fs_allowlist: Sequence[str]) -> tuple:
    return tuple(os.path.realpath(p) for p in fs_allowlist)


def _path_allowed(path, allowlist_real: Sequence[str]) -> bool:
    try:
        real = os.path.realpath(path)
    except OSError:
        return False
    return any(real == a or real.startswith(a.rstrip("/") + "/") for a in allowlist_real)


def install_guards(capabilities: FrozenSet[Capability], fs_allowlist: Sequence[str]) -> None:
    """Monkeypatch the file and socket primitives of *this interpreter
    process* to enforce `capabilities`/`fs_allowlist`. Must be called before
    any tool code runs; this process is short-lived and exits right after the
    single tool call it was spawned for, so there is nothing to "un-patch"."""

    allowlist_real = _resolve_allowlist(fs_allowlist)
    can_read = Capability.FS_READ in capabilities
    can_write = Capability.FS_WRITE in capabilities
    can_net = Capability.NETWORK in capabilities

    def _check_fs(path, write_mode: bool) -> None:
        if write_mode and not can_write:
            raise CapabilityDenied(f"fs_write capability not granted for {path!r}")
        if not write_mode and not can_read:
            raise CapabilityDenied(f"fs_read capability not granted for {path!r}")
        if not _path_allowed(path, allowlist_real):
            raise CapabilityDenied(f"path {path!r} outside fs allowlist {list(fs_allowlist)}")

    def guarded_open(file, mode="r", *args, **kwargs):
        if isinstance(file, (str, bytes, os.PathLike)):
            write_mode = any(c in mode for c in ("w", "a", "x", "+"))
            _check_fs(file, write_mode)
        return _real_open(file, mode, *args, **kwargs)

    def guarded_os_open(path, flags, *args, **kwargs):
        write_mode = bool(flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_APPEND | os.O_TRUNC))
        _check_fs(path, write_mode)
        return _real_os_open(path, flags, *args, **kwargs)

    def guarded_socket_init(self, *args, **kwargs):
        if not can_net:
            raise CapabilityDenied("network capability not granted")
        return _real_socket_init(self, *args, **kwargs)

    builtins.open = guarded_open
    io.open = guarded_open
    os.open = guarded_os_open
    socket.socket.__init__ = guarded_socket_init
