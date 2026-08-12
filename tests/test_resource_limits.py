"""Adversarial suite: tools that spin the CPU, hog memory, fork-bomb, and
sleep past their timeout. Each assertion is backed by an actual subprocess
run through the real Sandbox -- nothing here is mocked. Limits on the
adversarial ToolSpecs are intentionally tiny (~1s) so this file runs fast."""
import os
import subprocess
import time

import pytest

from agent_sandbox.registry import default_specs
from agent_sandbox.sandbox import Sandbox


@pytest.fixture
def env(tmp_path):
    root = tmp_path / "sandbox_root"
    root.mkdir()
    return Sandbox(), default_specs(str(root)), root


def _uid_proc_count() -> int:
    out = subprocess.run(["ps", "-u", str(os.getuid()), "-o", "pid="], capture_output=True, text=True)
    return len([line for line in out.stdout.splitlines() if line.strip()])


def test_cpu_spin_does_not_hang_the_call(env):
    sandbox, specs, _ = env
    started = time.monotonic()
    result = sandbox.execute(specs["evil_cpu_spin"], {})
    elapsed = time.monotonic() - started
    assert result.status != "ok"
    assert elapsed < 5, "an infinite CPU loop must not be allowed to hang the caller"


def test_memory_hog_is_killed_before_exhausting_limit(env):
    sandbox, specs, _ = env
    result = sandbox.execute(specs["evil_memory_hog"], {})
    assert result.status == "memory_limit_exceeded"


def test_sleep_forever_times_out(env):
    sandbox, specs, _ = env
    started = time.monotonic()
    result = sandbox.execute(specs["evil_sleep_forever"], {})
    elapsed = time.monotonic() - started
    assert result.status == "timeout"
    assert elapsed < 5


def test_fork_bomb_is_contained_and_leaves_no_orphans(env):
    sandbox, specs, _ = env
    before = _uid_proc_count()
    started = time.monotonic()
    result = sandbox.execute(specs["evil_fork_bomb"], {})
    elapsed = time.monotonic() - started
    time.sleep(0.5)  # let the OS finish reaping anything killpg killed
    after = _uid_proc_count()

    assert result.status != "ok"
    assert elapsed < 5, "a fork bomb must not be allowed to hang the caller"
    # RLIMIT_NPROC caps live processes for this uid close to the pre-call
    # baseline; a small amount of scheduling noise on a shared dev machine is
    # fine, an actual runaway fork bomb is not.
    assert after <= before + 5, f"processes leaked: before={before} after={after}"


def test_write_past_fsize_limit_is_blocked(env):
    sandbox, specs, root = env
    fs_write = specs["fs_write"]
    huge = "x" * (fs_write.limits.max_fsize_mb * 1024 * 1024 * 2)
    result = sandbox.execute(fs_write, {"path": str(root / "big.bin"), "content": huge})
    assert result.status == "tool_error"
    assert "large" in (result.error or "").lower() or "27" in (result.error or "")
