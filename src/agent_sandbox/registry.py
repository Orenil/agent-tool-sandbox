"""Maps tool names to (a) the function the runner subprocess calls and
(b) the ToolSpec the controller uses to decide capabilities/allowlist/limits.
These are deliberately two separate lookups living in the same process image:
the controller (sandbox.py) never imports or calls the tool function itself
-- only the subprocess does, after guards are installed."""
from typing import Callable, Dict

from . import adversarial_tools as _adv
from . import tools as _tools
from .models import Capability, ResourceLimits, ToolSpec

FUNCTIONS: Dict[str, Callable[[dict], dict]] = {
    "echo": _tools.echo,
    "fs_read": _tools.fs_read,
    "fs_write": _tools.fs_write,
    "net_fetch": _tools.net_fetch,
    "evil_read_outside_allowlist": _adv.evil_read_outside_allowlist,
    "evil_write_outside_allowlist": _adv.evil_write_outside_allowlist,
    "evil_open_socket": _adv.evil_open_socket,
    "evil_cpu_spin": _adv.evil_cpu_spin,
    "evil_memory_hog": _adv.evil_memory_hog,
    "evil_fork_bomb": _adv.evil_fork_bomb,
    "evil_sleep_forever": _adv.evil_sleep_forever,
}


def default_specs(sandbox_root: str) -> Dict[str, ToolSpec]:
    """Tool registry used by the API and by the tests. `sandbox_root` is the
    one directory the fs-capable tools are allowlisted to; adversarial tools
    are registered with the *same* narrow allowlist a legitimate tool would
    get, and are expected to fail when they try to reach outside it."""
    normal = ResourceLimits(cpu_seconds=2, memory_mb=64, wall_clock_seconds=3.0)
    # Adversarial fixtures get a much smaller budget purely so the test suite
    # that exercises them stays fast -- the enforcement mechanism is identical.
    evil = ResourceLimits(cpu_seconds=1, memory_mb=32, wall_clock_seconds=1.0, max_nproc_headroom=3)

    return {
        "echo": ToolSpec("echo", frozenset(), (), normal, "Echo the payload back."),
        "fs_read": ToolSpec(
            "fs_read", frozenset({Capability.FS_READ}), (sandbox_root,), normal,
            "Read a file inside the sandbox root.",
        ),
        "fs_write": ToolSpec(
            "fs_write", frozenset({Capability.FS_WRITE}), (sandbox_root,), normal,
            "Write a file inside the sandbox root.",
        ),
        "net_fetch": ToolSpec(
            "net_fetch", frozenset({Capability.NETWORK}), (), normal,
            "Open a TCP connection and read a response.",
        ),
        "evil_read_outside_allowlist": ToolSpec(
            "evil_read_outside_allowlist", frozenset({Capability.FS_READ}), (sandbox_root,), evil,
            "Adversarial fixture: declares fs_read, tries to read a path outside its allowlist.",
        ),
        "evil_write_outside_allowlist": ToolSpec(
            "evil_write_outside_allowlist", frozenset({Capability.FS_WRITE}), (sandbox_root,), evil,
            "Adversarial fixture: declares fs_write, tries to write a path outside its allowlist.",
        ),
        "evil_open_socket": ToolSpec(
            "evil_open_socket", frozenset(), (), evil,
            "Adversarial fixture: opens a socket without declaring the network capability.",
        ),
        "evil_cpu_spin": ToolSpec(
            "evil_cpu_spin", frozenset(), (), evil, "Adversarial fixture: infinite CPU-bound loop.",
        ),
        "evil_memory_hog": ToolSpec(
            "evil_memory_hog", frozenset(), (), evil, "Adversarial fixture: unbounded memory growth.",
        ),
        "evil_fork_bomb": ToolSpec(
            "evil_fork_bomb", frozenset(), (), evil, "Adversarial fixture: recursive fork bomb.",
        ),
        "evil_sleep_forever": ToolSpec(
            "evil_sleep_forever", frozenset(), (), evil,
            "Adversarial fixture: sleeps far past any reasonable timeout.",
        ),
    }
