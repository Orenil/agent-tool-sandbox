"""FastAPI surface over the sandbox.

POST /tools/{name}/call executes one tool call end to end -- spawn, enforce
limits, hash input/output, append to the audit log -- and returns the result
plus its audit hashes. GET /audit/verify recomputes the whole hash chain and
reports the first tampered row, if any.
"""
import os
import tempfile
from dataclasses import asdict

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from .audit import AuditLog
from .registry import default_specs
from .sandbox import Sandbox

SANDBOX_ROOT = os.environ.get("AGENT_SANDBOX_ROOT") or tempfile.mkdtemp(prefix="agent_sandbox_")
os.makedirs(SANDBOX_ROOT, exist_ok=True)
AUDIT_DB = os.environ.get("AGENT_SANDBOX_AUDIT_DB", ":memory:")

app = FastAPI(title="agent-tool-sandbox")
sandbox = Sandbox()
audit_log = AuditLog(AUDIT_DB)
SPECS = default_specs(SANDBOX_ROOT)


class ToolCallRequest(BaseModel):
    payload: dict = {}


@app.get("/tools")
def list_tools():
    return {
        name: {
            "capabilities": sorted(c.value for c in spec.capabilities),
            "fs_allowlist": list(spec.fs_allowlist),
            "description": spec.description,
        }
        for name, spec in SPECS.items()
    }


@app.post("/tools/{tool_name}/call")
def call_tool(tool_name: str, req: ToolCallRequest):
    spec = SPECS.get(tool_name)
    if spec is None:
        raise HTTPException(status_code=404, detail=f"unknown tool {tool_name!r}")
    result = sandbox.execute(spec, req.payload)
    chain_entry = audit_log.record(result)
    return {**asdict(result), **chain_entry}


@app.get("/audit/log")
def get_audit_log():
    return audit_log.all_records()


@app.get("/audit/verify")
def verify_audit():
    valid, first_invalid_seq = audit_log.verify_chain()
    return {"valid": valid, "first_invalid_seq": first_invalid_seq}
