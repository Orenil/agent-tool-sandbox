"""Entry point executed inside the sandboxed subprocess:
`python -m agent_sandbox.runner`.

Reads a single JSON request from stdin, installs the capability guards for
*this call only*, invokes the named tool function, and writes exactly one
JSON line to stdout. stdout is the only channel back to the controller
(sandbox.py), which is what gets hashed into the audit log -- so whatever
this process claims happened is exactly what the hash chain records.
"""
import json
import sys

from .guards import CapabilityDenied, install_guards
from .models import Capability
from .registry import FUNCTIONS


def main() -> None:
    request = json.loads(sys.stdin.read())
    tool_name = request["tool"]
    capabilities = frozenset(Capability(c) for c in request["capabilities"])
    fs_allowlist = request["fs_allowlist"]
    payload = request["payload"]

    install_guards(capabilities, fs_allowlist)

    func = FUNCTIONS.get(tool_name)
    if func is None:
        print(json.dumps({"ok": False, "error": f"unknown tool {tool_name!r}", "error_type": "UnknownTool"}))
        return

    try:
        result = func(payload)
        print(json.dumps({"ok": True, "result": result}))
    except CapabilityDenied as e:
        print(json.dumps({"ok": False, "error": str(e), "error_type": "CapabilityDenied"}))
    except Exception as e:  # noqa: BLE001 - deliberately broad: any tool exception must not crash the runner
        print(json.dumps({"ok": False, "error": str(e), "error_type": type(e).__name__}))


if __name__ == "__main__":
    main()
