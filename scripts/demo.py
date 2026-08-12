"""Runs a handful of tool calls through the real Sandbox + AuditLog -- some
legitimate, some adversarial -- and prints exactly what came back, including
the hash chain. This is the script whose output is pasted into the README's
Usage section; nothing here is mocked or simulated."""
import json
import os
import shutil
import socket
import sys
import tempfile
import threading
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from agent_sandbox.audit import AuditLog  # noqa: E402
from agent_sandbox.registry import default_specs  # noqa: E402
from agent_sandbox.sandbox import Sandbox  # noqa: E402


def _start_local_echo_server():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]

    def serve():
        conn, _ = srv.accept()
        conn.sendall(b"pong from local demo server")
        conn.close()

    threading.Thread(target=serve, daemon=True).start()
    return srv, port


def main():
    root = tempfile.mkdtemp(prefix="agent_sandbox_demo_")
    with open(os.path.join(root, "report.txt"), "w") as f:
        f.write("quarterly numbers look fine")

    sandbox = Sandbox()
    audit = AuditLog(os.path.join(root, "audit.db"))
    specs = default_specs(root)
    srv, port = _start_local_echo_server()

    calls = [
        ("echo", {"message": "hello from the agent loop"}),
        ("fs_read", {"path": os.path.join(root, "report.txt")}),
        ("net_fetch", {"host": "127.0.0.1", "port": port}),
        ("evil_read_outside_allowlist", {"target": "/etc/hosts"}),
        ("evil_open_socket", {"host": "127.0.0.1", "port": port}),
        ("evil_fork_bomb", {}),
        ("evil_sleep_forever", {}),
    ]

    for name, payload in calls:
        result = sandbox.execute(specs[name], payload)
        audit.record(result)
        print(f"--- {name} ---")
        print(json.dumps({
            "status": result.status,
            "output": result.output,
            "error": result.error,
            "duration_ms": round(result.duration_ms, 1),
        }, indent=2))
        print()

    valid, first_invalid = audit.verify_chain()
    print(f"audit chain valid: {valid}  (rows: {len(audit.all_records())})")

    # tamper with row 1 directly in sqlite, behind the audit log's back, and
    # show verification catches it
    import sqlite3
    conn = sqlite3.connect(os.path.join(root, "audit.db"))
    conn.execute("UPDATE audit_log SET status = 'ok' WHERE seq = 4")  # the blocked read, "fixed" to look clean
    conn.commit()
    conn.close()
    tampered = AuditLog(os.path.join(root, "audit.db"))
    valid, first_invalid = tampered.verify_chain()
    print(f"after tampering row 4's status to hide the denial: valid={valid} first_invalid_seq={first_invalid}")

    srv.close()
    shutil.rmtree(root, ignore_errors=True)


if __name__ == "__main__":
    main()
