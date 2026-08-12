"""End-to-end FastAPI surface: list tools, call a tool through the HTTP API,
verify the audit chain via the API, and confirm a malicious call routed
through the API is blocked exactly like it is when called directly."""
import importlib
import os

import pytest
from fastapi.testclient import TestClient


@pytest.fixture
def client(tmp_path):
    root = tmp_path / "sandbox_root"
    root.mkdir()
    os.environ["AGENT_SANDBOX_ROOT"] = str(root)
    os.environ["AGENT_SANDBOX_AUDIT_DB"] = str(tmp_path / "audit.db")
    import agent_sandbox.api as api_module
    importlib.reload(api_module)  # re-read env vars set above into a fresh app instance
    return TestClient(api_module.app)


def test_list_tools_reports_declared_capabilities(client):
    r = client.get("/tools")
    assert r.status_code == 200
    data = r.json()
    assert data["fs_read"]["capabilities"] == ["fs_read"]
    assert data["net_fetch"]["capabilities"] == ["network"]
    assert data["echo"]["capabilities"] == []


def test_call_echo_records_audit_entry(client):
    r = client.post("/tools/echo/call", json={"payload": {"message": "hi"}})
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "ok"
    assert body["output"]["echo"] == "hi"
    assert "record_hash" in body and "input_hash" in body

    verify = client.get("/audit/verify").json()
    assert verify["valid"] is True

    log = client.get("/audit/log").json()
    assert len(log) == 1
    assert log[0]["tool_name"] == "echo"


def test_unknown_tool_is_404(client):
    r = client.post("/tools/does_not_exist/call", json={"payload": {}})
    assert r.status_code == 404


def test_malicious_read_is_blocked_through_the_api(client):
    r = client.post("/tools/evil_read_outside_allowlist/call", json={"payload": {"target": "/etc/hosts"}})
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "capability_denied"

    verify = client.get("/audit/verify").json()
    assert verify["valid"] is True  # the denial itself is faithfully audited, chain still intact


def test_multiple_calls_keep_the_chain_valid(client):
    for i in range(4):
        client.post("/tools/echo/call", json={"payload": {"message": str(i)}})
    verify = client.get("/audit/verify").json()
    assert verify["valid"] is True
    assert len(client.get("/audit/log").json()) == 4
