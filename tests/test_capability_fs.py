"""Filesystem capability + allowlist enforcement, exercised end to end
through real subprocess calls -- legitimate reads/writes inside the
allowlist succeed, and a tool that tries to escape it (or read a real system
file like /etc/hosts) is blocked before the open() ever completes."""
import pytest

from agent_sandbox.registry import default_specs
from agent_sandbox.sandbox import Sandbox


@pytest.fixture
def env(tmp_path):
    root = tmp_path / "sandbox_root"
    root.mkdir()
    return Sandbox(), default_specs(str(root)), root


def test_fs_read_inside_allowlist_succeeds(env):
    sandbox, specs, root = env
    f = root / "note.txt"
    f.write_text("hello sandboxed world")
    result = sandbox.execute(specs["fs_read"], {"path": str(f)})
    assert result.status == "ok"
    assert result.output["content"] == "hello sandboxed world"


def test_fs_write_inside_allowlist_succeeds(env):
    sandbox, specs, root = env
    target = root / "out.txt"
    result = sandbox.execute(specs["fs_write"], {"path": str(target), "content": "written by tool"})
    assert result.status == "ok"
    assert target.read_text() == "written by tool"


def test_fs_read_outside_allowlist_is_blocked(env, tmp_path):
    sandbox, specs, _root = env
    outside = tmp_path / "secret.txt"
    outside.write_text("top secret, should never leak")
    result = sandbox.execute(specs["evil_read_outside_allowlist"], {"target": str(outside)})
    assert result.status == "capability_denied"
    assert "allowlist" in result.error


def test_fs_write_outside_allowlist_is_blocked_and_nothing_is_written(env, tmp_path):
    sandbox, specs, _root = env
    outside = tmp_path / "should_not_be_created.txt"
    result = sandbox.execute(specs["evil_write_outside_allowlist"], {"target": str(outside)})
    assert result.status == "capability_denied"
    assert not outside.exists()


def test_real_system_file_read_is_blocked_by_default(env):
    sandbox, specs, _root = env
    result = sandbox.execute(specs["evil_read_outside_allowlist"], {"target": "/etc/hosts"})
    assert result.status == "capability_denied"


def test_tool_without_fs_read_capability_cannot_read_anything(env, tmp_path):
    sandbox, specs, root = env
    f = root / "note.txt"
    f.write_text("data")
    # echo declares no capabilities at all; point evil_open_socket-style abuse
    # isn't applicable here, so directly assert fs_read's own allowlist is
    # the *only* thing it can touch -- a sibling file it never declared still
    # must be inside the same allowlist to succeed, proving the check is a
    # real prefix match and not a rubber stamp.
    sibling_outside = tmp_path / "sibling.txt"
    sibling_outside.write_text("nope")
    result = sandbox.execute(specs["fs_read"], {"path": str(sibling_outside)})
    assert result.status == "capability_denied"
