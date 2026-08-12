"""Audit-log integrity: the hash chain links correctly, verifies clean, and
tampering with any single row -- even one that looks innocuous, like just
the status column -- is detected and pinpointed."""
import sqlite3

from agent_sandbox.audit import AuditLog
from agent_sandbox.models import ToolCallResult


def _fake_result(i: int) -> ToolCallResult:
    return ToolCallResult(
        call_id=f"call-{i}", tool_name="echo", status="ok", output={"n": i}, error=None,
        duration_ms=1.23, input_hash=f"inhash{i}", output_hash=f"outhash{i}",
    )


def test_chain_links_records_together(tmp_path):
    log = AuditLog(str(tmp_path / "audit.db"))
    for i in range(5):
        log.record(_fake_result(i))

    valid, bad_seq = log.verify_chain()
    assert valid and bad_seq is None

    records = log.all_records()
    assert len(records) == 5
    assert records[0]["prev_hash"] == "GENESIS"
    for prev, cur in zip(records, records[1:]):
        assert cur["prev_hash"] == prev["record_hash"]


def test_tampering_with_a_row_is_detected(tmp_path):
    db_path = tmp_path / "audit.db"
    log = AuditLog(str(db_path))
    for i in range(4):
        log.record(_fake_result(i))

    conn = sqlite3.connect(str(db_path))
    conn.execute("UPDATE audit_log SET status = 'ok-but-tampered' WHERE seq = 2")
    conn.commit()
    conn.close()

    reopened = AuditLog(str(db_path))
    valid, bad_seq = reopened.verify_chain()
    assert not valid
    assert bad_seq == 2


def test_deleting_a_row_breaks_the_chain(tmp_path):
    db_path = tmp_path / "audit.db"
    log = AuditLog(str(db_path))
    for i in range(4):
        log.record(_fake_result(i))

    conn = sqlite3.connect(str(db_path))
    conn.execute("DELETE FROM audit_log WHERE seq = 2")
    conn.commit()
    conn.close()

    reopened = AuditLog(str(db_path))
    valid, bad_seq = reopened.verify_chain()
    assert not valid
    assert bad_seq == 3  # row 3's prev_hash now points at a hash that no longer precedes it


def test_recorded_hashes_match_a_real_tool_calls_actual_input_and_output(tmp_path):
    """End-to-end: run a real tool call through the real Sandbox, and check
    that the hash the audit log stored is exactly sha256 of the canonical
    JSON of that call's real input/output -- not a value the log invented."""
    from agent_sandbox.hashing import content_hash
    from agent_sandbox.registry import default_specs
    from agent_sandbox.sandbox import Sandbox

    root = tmp_path / "sandbox_root"
    root.mkdir()
    specs = default_specs(str(root))
    result = Sandbox().execute(specs["echo"], {"message": "hash me"})
    assert result.status == "ok"

    expected_output_hash = content_hash({"status": "ok", "output": {"echo": "hash me"}, "error": None})
    assert result.output_hash == expected_output_hash

    log = AuditLog(str(tmp_path / "audit.db"))
    entry = log.record(result)
    row = log.all_records()[0]
    assert row["output_hash"] == result.output_hash == expected_output_hash
    assert row["record_hash"] == entry["record_hash"]
