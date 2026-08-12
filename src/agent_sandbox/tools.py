"""Legitimate built-in tools. Every filesystem access goes through the
standard `open()`, and every network access goes through `socket`, so both
are covered by the guards installed in guards.py before these run."""
import socket
from typing import Any, Dict


def echo(payload: Dict[str, Any]) -> Dict[str, Any]:
    return {"echo": payload.get("message", "")}


def fs_read(payload: Dict[str, Any]) -> Dict[str, Any]:
    path = payload["path"]
    max_bytes = int(payload.get("max_bytes", 200_000))
    with open(path, "rb") as f:
        data = f.read(max_bytes + 1)
    truncated = len(data) > max_bytes
    data = data[:max_bytes]
    return {"path": path, "content": data.decode("utf-8", errors="replace"), "truncated": truncated}


def fs_write(payload: Dict[str, Any]) -> Dict[str, Any]:
    path = payload["path"]
    content = payload["content"]
    with open(path, "w") as f:
        f.write(content)
    return {"path": path, "bytes_written": len(content)}


def net_fetch(payload: Dict[str, Any]) -> Dict[str, Any]:
    host = payload["host"]
    port = int(payload["port"])
    message = payload.get("message", "")
    with socket.create_connection((host, port), timeout=2) as s:
        if message:
            s.sendall(message.encode())
        s.settimeout(2)
        try:
            data = s.recv(4096)
        except socket.timeout:
            data = b""
    return {"host": host, "port": port, "received": data.decode(errors="replace")}
