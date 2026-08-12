"""The sandbox controller: spawns one short-lived subprocess per tool call,
applies POSIX resource limits before the tool's code ever runs, and enforces
wall-clock and memory ceilings with an active watchdog since not every limit
that matters can be expressed as an rlimit. Kills the *entire process group*
on any violation so a tool that forked children can't leave orphans behind.
"""
import json
import os
import resource
import signal
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path
from typing import Optional

import psutil

from .hashing import content_hash
from .models import ToolCallResult, ToolSpec

# The directory containing the `agent_sandbox` package itself (src/). The
# child process is spawned with a deliberately minimal, scrubbed environment
# (see `execute` below) for isolation -- it doesn't inherit the parent's
# PYTHONPATH/site-packages, so it needs to be told explicitly where to find
# this package in order to `python -m agent_sandbox.runner` at all.
_SRC_DIR = str(Path(__file__).resolve().parent.parent)

_SIGNAL_STATUS = {
    signal.SIGXCPU: "cpu_limit_exceeded",
    getattr(signal, "SIGXFSZ", 25): "fsize_limit_exceeded",
    signal.SIGKILL: "killed",
    signal.SIGSEGV: "killed",
    signal.SIGABRT: "killed",
}

_POLL_INTERVAL_S = 0.02
_REAP_GRACE_S = 2.0


class Sandbox:
    def __init__(self, python_executable: Optional[str] = None):
        self.python = python_executable or sys.executable

    @staticmethod
    def _uid_proc_count() -> int:
        """Live process count for the current uid, used as the baseline for
        RLIMIT_NPROC. RLIMIT_NPROC on BSD/Darwin is per-*uid*, not
        per-process-tree, so a fixed absolute limit would be meaningless on a
        shared dev machine that already runs hundreds of processes -- we set
        the ceiling relative to what's already running instead."""
        try:
            out = subprocess.run(
                ["ps", "-u", str(os.getuid()), "-o", "pid="],
                capture_output=True, text=True, timeout=2,
            )
            return len([line for line in out.stdout.splitlines() if line.strip()])
        except Exception:
            return 0

    @staticmethod
    def _preexec(limits, nproc_limit: int):
        """Runs in the child, after fork(), before exec(). Every limit here
        is a real kernel-enforced rlimit, verified on this host:
        RLIMIT_CPU (SIGXCPU on breach), RLIMIT_FSIZE (write fails past the
        cap), RLIMIT_NOFILE, RLIMIT_NPROC (fork() fails with EAGAIN once the
        uid-wide count is hit -- this is what stops the fork-bomb fixture).
        RLIMIT_AS is attempted too: it's a real, kernel-enforced memory
        ceiling on Linux, but this specific macOS kernel refuses to set it at
        all (verified empirically -- see README), so it's wrapped in a
        try/except and memory is instead enforced by the watchdog poll loop
        below."""

        def _apply():
            os.setsid()
            resource.setrlimit(resource.RLIMIT_CPU, (limits.cpu_seconds, limits.cpu_seconds + 1))
            fsize_bytes = limits.max_fsize_mb * 1024 * 1024
            resource.setrlimit(resource.RLIMIT_FSIZE, (fsize_bytes, fsize_bytes))
            resource.setrlimit(resource.RLIMIT_NOFILE, (limits.max_nofile, limits.max_nofile))
            resource.setrlimit(resource.RLIMIT_NPROC, (nproc_limit, nproc_limit))
            try:
                mem_bytes = limits.memory_mb * 1024 * 1024
                resource.setrlimit(resource.RLIMIT_AS, (mem_bytes, mem_bytes))
            except (ValueError, OSError):
                pass  # not settable on this kernel; watchdog below is the real enforcement

        return _apply

    def execute(self, spec: ToolSpec, payload: dict) -> ToolCallResult:
        call_id = str(uuid.uuid4())
        request = {
            "tool": spec.name,
            "capabilities": [c.value for c in spec.capabilities],
            "fs_allowlist": list(spec.fs_allowlist),
            "payload": payload,
        }
        input_hash = content_hash(request)
        limits = spec.limits
        nproc_limit = self._uid_proc_count() + limits.max_nproc_headroom

        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": os.environ.get("HOME", "/tmp"),
            "PYTHONPATH": _SRC_DIR,
        }
        started = time.monotonic()

        proc = subprocess.Popen(
            [self.python, "-m", "agent_sandbox.runner"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            preexec_fn=self._preexec(limits, nproc_limit), env=env, text=True,
        )
        try:
            pgid = os.getpgid(proc.pid)
        except ProcessLookupError:
            pgid = None

        result_box: dict = {}
        done = threading.Event()

        def _communicate():
            try:
                out, err = proc.communicate(input=json.dumps(request))
            except Exception as e:  # noqa: BLE001
                out, err = "", str(e)
            result_box["stdout"], result_box["stderr"] = out, err
            done.set()

        reader = threading.Thread(target=_communicate, daemon=True)
        reader.start()

        deadline = started + limits.wall_clock_seconds
        killed_reason: Optional[str] = None
        while not done.is_set():
            if time.monotonic() >= deadline:
                killed_reason = "timeout"
                break
            try:
                rss = psutil.Process(proc.pid).memory_info().rss
                if rss > limits.memory_mb * 1024 * 1024:
                    killed_reason = "memory_limit_exceeded"
                    break
            except psutil.NoSuchProcess:
                pass
            done.wait(_POLL_INTERVAL_S)

        if killed_reason and pgid is not None:
            try:
                os.killpg(pgid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            done.wait(_REAP_GRACE_S)
        reader.join(timeout=_REAP_GRACE_S)

        if not killed_reason and proc.returncode is not None and proc.returncode < 0:
            killed_reason = _SIGNAL_STATUS.get(-proc.returncode, "killed")

        duration_ms = (time.monotonic() - started) * 1000
        stdout = result_box.get("stdout") or ""
        stderr = result_box.get("stderr") or ""
        truncated = len(stdout) > limits.max_output_bytes
        if truncated:
            stdout = stdout[: limits.max_output_bytes]

        if killed_reason:
            output, error, status = None, f"tool {killed_reason}", killed_reason
        else:
            status, output, error = self._parse_runner_output(stdout, stderr)

        output_hash = content_hash({"status": status, "output": output, "error": error})
        return ToolCallResult(
            call_id=call_id, tool_name=spec.name, status=status, output=output, error=error,
            duration_ms=duration_ms, input_hash=input_hash, output_hash=output_hash, truncated=truncated,
        )

    @staticmethod
    def _parse_runner_output(stdout: str, stderr: str):
        line = stdout.strip().splitlines()[-1] if stdout.strip() else ""
        try:
            parsed = json.loads(line)
        except json.JSONDecodeError:
            parsed = None

        if parsed is None:
            return "sandbox_error", None, (stderr[-2000:] or "no output from tool process")
        if parsed.get("ok"):
            return "ok", parsed.get("result"), None
        status = "capability_denied" if parsed.get("error_type") == "CapabilityDenied" else "tool_error"
        return status, None, parsed.get("error")
