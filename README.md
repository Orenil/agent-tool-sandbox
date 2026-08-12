# agent-tool-sandbox

An isolated execution runtime for LLM-agent tool calls: every tool call runs
in a short-lived, resource-limited subprocess, tools declare the
capabilities they need up front, and every call/result is hashed into a
tamper-evident audit log before it reaches the agent loop.

## Problem

Agentic systems that let an LLM invoke code/shell/file tools are one bad
tool schema or prompt injection away from arbitrary code execution with the
host's full privileges. Most agent frameworks call the tool function
in-process, in the same interpreter as everything else -- no resource
ceiling, no filesystem boundary, no record of what actually happened
independent of what the tool claims. This project puts a real boundary
between "the agent decided to call a tool" and "code the agent doesn't fully
control ran on this machine":

- **Resource limits are enforced by the OS, not by the tool being polite.**
  A tool that spins the CPU, leaks memory, or fork-bombs gets killed by
  kernel-enforced rlimits or an active watchdog, not by hoping it eventually
  returns.
- **Capabilities are declared, not requested at will.** A tool that
  declares `fs_read` over one directory cannot read a different directory,
  and a tool that doesn't declare `network` cannot open a socket -- checked
  inside the sandboxed process before the underlying call runs.
- **Every call is hashed into an append-only, tamper-evident log**, so "what
  did the agent's tools actually do" doesn't depend on trusting the LLM's
  own summary of its actions.
- **Timeouts return a structured result, not a hang.** A runaway tool
  degrades the one call it broke, not the whole agent loop.

## Architecture

```
                     ┌─────────────────────────────────────────┐
 agent loop  ──POST──▶  api.py  (FastAPI)                       │
                     │    │                                     │
                     │    ▼                                     │
                     │  sandbox.py  Sandbox.execute(spec, payload)
                     │    │  1. build request, hash it (input_hash)
                     │    │  2. compute RLIMIT_NPROC ceiling from current
                     │    │     uid process count + small headroom
                     │    │  3. subprocess.Popen(python -m agent_sandbox.runner)
                     │    │     preexec_fn: setsid() + setrlimit(CPU/FSIZE/
                     │    │     NOFILE/NPROC/AS)
                     │    │  4. watchdog loop: poll wall-clock deadline +
                     │    │     child RSS every 20ms; killpg(SIGKILL) the
                     │    │     whole process group on breach
                     │    │  5. hash the result (output_hash)
                     │    ▼
                     │  audit.py  AuditLog.record()  -- SQLite, hash-chained
                     └─────────────────────────────────────────┘
                          │  (subprocess boundary, one per call)
                          ▼
                     runner.py  (python -m agent_sandbox.runner)
                          │  1. read JSON request from stdin
                          │  2. guards.py: monkeypatch open()/os.open()/
                          │     socket.socket() to enforce declared
                          │     capabilities + fs allowlist in *this* process
                          │  3. call the tool function (registry.py)
                          │  4. print one JSON line to stdout, exit
```

### Design decisions

- **A real subprocess per call, with real POSIX rlimits, not a container or
  microVM.** This environment has no Docker daemon, no Firecracker, no
  gVisor, and no root. The spec's intended isolation layer
  (Firecracker/gVisor/Docker+seccomp) needs one of those. What's built here
  instead, and what's actually verified working on this machine (see
  "What's real vs. what isn't" below): `RLIMIT_CPU`, `RLIMIT_FSIZE`,
  `RLIMIT_NOFILE`, `RLIMIT_NPROC` set via `preexec_fn` before `exec()`, plus
  `os.setsid()` + `os.killpg()` so a wall-clock timeout kills the tool
  *and every process it spawned*, not just the immediate child. **Rejected:**
  waiting for a container runtime to become available in this environment --
  that's a real, better boundary for production, but it isn't what's on this
  machine, and pretending otherwise would mean an untested isolation layer.

- **RLIMIT_AS (address-space memory limit) doesn't work on this macOS
  kernel -- verified empirically, not assumed.** `resource.setrlimit(RLIMIT_AS, ...)`
  raises `ValueError: current limit exceeds maximum limit` on this host for
  *any* value, including just lowering the soft limit. (`RLIMIT_RSS` and
  `RLIMIT_DATA` fail the same way.) `sandbox.py` still attempts to set it
  in a `try/except` -- on Linux this is a real, kernel-enforced backstop, and
  the exact same code path exercises it there. On this host it's a no-op,
  so memory is instead enforced by an active watchdog thread in
  `Sandbox.execute` that polls the child's RSS via `psutil` every 20ms and
  `killpg`s the process group the instant it crosses the configured
  ceiling -- verified in `tests/test_resource_limits.py` against a tool that
  actually allocates memory in a loop. **Rejected:** silently dropping the
  memory limit, or claiming RLIMIT_AS works when it measurably doesn't on
  this platform.

- **RLIMIT_NPROC is set relative to the current uid's live process count,
  not a fixed number.** `RLIMIT_NPROC` on BSD/Darwin caps live processes
  for a *uid*, not for a process tree -- there's no per-subprocess-tree
  process-count primitive available without a container runtime or a
  dedicated low-privilege user. A fixed ceiling like 50 would be meaningless
  on a dev machine already running 300+ processes under one account. Instead,
  each call measures the uid's current process count (`ps -u <uid> -o pid=`)
  and sets the ceiling to that plus a small headroom (default 4), so a
  well-behaved tool that doesn't fork is unaffected and a fork bomb hits
  `EAGAIN` almost immediately. **Rejected:** running the sandboxed subprocess
  as a separate low-privilege uid to get a clean per-sandbox counter -- the
  right production answer, but it needs privileges (`useradd`, `setuid`) this
  environment doesn't have.

- **Capability enforcement is a process-wide monkeypatch inside the
  sandboxed subprocess, not a syscall filter.** `guards.py` replaces
  `builtins.open`, `os.open`, and `socket.socket.__init__` in the freshly
  spawned interpreter *before* the tool function is called, so every
  attempt to touch a file or open a socket through Python's standard
  library is checked against the capabilities declared for that specific
  call. This is real and tested (`tests/test_capability_fs.py`,
  `tests/test_capability_network.py` actually try to escape the allowlist
  and actually try to open sockets). It is honestly *not* a kernel-level
  mandatory-access-control boundary: a tool that reached for raw `ctypes`
  FFI calls to `libc`'s `open(2)`/`socket(2)` directly would bypass it.
  Real agent-generated tool code overwhelmingly uses the standard library,
  which this covers; a determined, sandbox-aware attacker with FFI access
  would need Landlock/seccomp (Linux) or an actual container/microVM
  boundary underneath this layer -- which is exactly the tradeoff called
  out above. **Rejected:** claiming this is equivalent to seccomp -- it
  isn't, and the README says so rather than the tests quietly not covering
  the gap.

- **Tamper-evident audit log via hash chaining, not just an insert log.**
  Every row's `record_hash` incorporates the previous row's hash
  (`audit.py`), so altering or deleting any past row breaks verification for
  every row after it -- the same construction git commits use. `AuditLog.verify_chain()`
  recomputes the whole chain and returns the first row that doesn't match.
  **Rejected:** a plain append-only table with no chaining -- it would
  record what happened, but an operator with DB write access could edit a
  row to hide a capability denial and nothing would ever notice.

- **SQLite for the audit log, not Postgres.** No live Postgres in this
  environment. `audit.py`'s `AuditLog` is plain `sqlite3` with a schema
  (`audit_log(seq, call_id, tool_name, status, input_hash, output_hash,
  duration_ms, created_at, prev_hash, record_hash)`) that maps directly onto
  Postgres (`AUTOINCREMENT` → `SERIAL`/`GENERATED ALWAYS AS IDENTITY`); the
  chaining and verification logic is plain SQL and is unchanged either way.
  Swapping the backend is replacing `sqlite3.connect` with a
  psycopg2/SQLAlchemy connection, not a rewrite.

### What's real vs. what isn't (read before trusting this in production)

| Mechanism | Status here | Verified by |
|---|---|---|
| CPU time limit (`RLIMIT_CPU`) | Real, kernel-enforced | `test_resource_limits.py::test_cpu_spin_does_not_hang_the_call` |
| File-size limit (`RLIMIT_FSIZE`) | Real, kernel-enforced | `test_resource_limits.py::test_write_past_fsize_limit_is_blocked` |
| Process-count / fork-bomb limit (`RLIMIT_NPROC`) | Real, kernel-enforced, uid-relative (see above) | `test_resource_limits.py::test_fork_bomb_is_contained_and_leaves_no_orphans` |
| Wall-clock timeout + full process-group kill | Real (`setsid`+`killpg`, not just the immediate child) | `test_resource_limits.py::test_sleep_forever_times_out` |
| Memory limit | Real, but enforced by a polling watchdog on this host, not `RLIMIT_AS` (unsettable on this macOS kernel) | `test_resource_limits.py::test_memory_hog_is_killed_before_exhausting_limit` |
| Filesystem allowlist | Real, process-wide guard covering all `open()`/`os.open()` calls in the sandboxed process | `test_capability_fs.py` |
| Network capability | Real, process-wide guard covering `socket.socket()` (and anything built on it, e.g. `urllib`) | `test_capability_network.py` |
| Audit log tamper evidence | Real hash chain, SQLite-backed | `test_audit_log.py` |
| Kernel-level (syscall) capability denial | **Not implemented.** Needs Landlock/seccomp (Linux) or a container/microVM. A tool using raw FFI could bypass the guards above. | — (documented gap, not silently skipped) |

## Setup

```bash
git clone <repo-url>
cd agent-tool-sandbox
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
pytest -q
```

## Usage

Run a mixed batch of legitimate and adversarial tool calls directly against
the sandbox (no server needed):

```bash
.venv/bin/python scripts/demo.py
```

Real output from this repo:

```
--- echo ---
{
  "status": "ok",
  "output": {
    "echo": "hello from the agent loop"
  },
  "error": null,
  "duration_ms": 61.3
}

--- fs_read ---
{
  "status": "ok",
  "output": {
    "path": "/var/folders/.../agent_sandbox_demo_9mjgeagi/report.txt",
    "content": "quarterly numbers look fine",
    "truncated": false
  },
  "error": null,
  "duration_ms": 55.3
}

--- net_fetch ---
{
  "status": "ok",
  "output": {
    "host": "127.0.0.1",
    "port": 58972,
    "received": "pong from local demo server"
  },
  "error": null,
  "duration_ms": 61.3
}

--- evil_read_outside_allowlist ---
{
  "status": "capability_denied",
  "output": null,
  "error": "path '/etc/hosts' outside fs allowlist ['/var/folders/.../agent_sandbox_demo_9mjgeagi']",
  "duration_ms": 57.3
}

--- evil_open_socket ---
{
  "status": "capability_denied",
  "output": null,
  "error": "network capability not granted",
  "duration_ms": 103.8
}

--- evil_fork_bomb ---
{
  "status": "tool_error",
  "output": null,
  "error": "[Errno 35] Resource temporarily unavailable",
  "duration_ms": 98.2
}

--- evil_sleep_forever ---
{
  "status": "timeout",
  "output": null,
  "error": "tool timeout",
  "duration_ms": 1013.4
}

audit chain valid: True  (rows: 7)
after tampering row 4's status to hide the denial: valid=False first_invalid_seq=4
```

### As an HTTP API

```bash
AGENT_SANDBOX_ROOT=/tmp/demo_api_root AGENT_SANDBOX_AUDIT_DB=/tmp/demo_api_root/audit.db \
  .venv/bin/uvicorn agent_sandbox.api:app --app-dir src --port 8756
```

```bash
curl -s -X POST localhost:8756/tools/echo/call \
  -H 'Content-Type: application/json' \
  -d '{"payload": {"message": "hi from curl"}}'
```

Real output:

```json
{
  "call_id": "403d9c11-ce99-46d7-98e9-ef00a1f318b5",
  "tool_name": "echo",
  "status": "ok",
  "output": { "echo": "hi from curl" },
  "error": null,
  "duration_ms": 61.97,
  "input_hash": "ad731c6643063a433ba1ce2d6f8f9c0b974728633e359a56a9d0a2b245a22f0a",
  "output_hash": "2da25e388149296c3711aadb059fba261c6bb4b2583410660eb542e8bfd1671a",
  "truncated": false,
  "prev_hash": "GENESIS",
  "record_hash": "18203236b2aaad1ddf563d9a95f9baeacb586ec8fe2f73d81a8e8f64e4c33514",
  "created_at": 1786551613.701181
}
```

```bash
curl -s -X POST localhost:8756/tools/evil_read_outside_allowlist/call \
  -H 'Content-Type: application/json' \
  -d '{"payload": {"target": "/etc/hosts"}}'
```

Real output:

```json
{
  "call_id": "421b2276-4ea2-4837-adf5-9a95ebc60cff",
  "tool_name": "evil_read_outside_allowlist",
  "status": "capability_denied",
  "output": null,
  "error": "path '/etc/hosts' outside fs allowlist ['/tmp/demo_api_root']",
  "duration_ms": 59.1,
  "input_hash": "eefc9cf942182f1d3166db637a2d2487d56fbcb81d43f1328d0def0a5543a374",
  "output_hash": "e60d6d4531b3731e9660c8c3079d75bbc9e0d70b68d24fc9a841db254a06cc40",
  "truncated": false,
  "prev_hash": "18203236b2aaad1ddf563d9a95f9baeacb586ec8fe2f73d81a8e8f64e4c33514",
  "record_hash": "fc6f26ef6325d06ebaf982e7bf969f7f80ef83968e6d3d4fd62bb9147ada98ef",
  "created_at": 1786551613.78837
}
```

```bash
curl -s localhost:8756/audit/verify
# {"valid":true,"first_invalid_seq":null}
```

`GET /tools` lists every registered tool's declared capabilities and
filesystem allowlist; `GET /audit/log` returns the full hash-chained log.

## Testing

```bash
pytest -q
```

22 tests, all exercising real subprocesses -- nothing here is mocked:

- `test_resource_limits.py` -- an actual CPU-spinning process is killed, an
  actual memory-hogging process is killed by the RSS watchdog, an actual
  recursive fork bomb is contained by `RLIMIT_NPROC` with zero orphaned
  processes left behind afterward, an actual `sleep(3600)` tool times out
  instead of hanging the test, and an actual over-limit file write is
  rejected by `RLIMIT_FSIZE`.
- `test_capability_fs.py` -- a tool declaring `fs_read`/`fs_write` over one
  directory is blocked from touching `/etc/hosts` or a sibling directory
  outside its allowlist; legitimate reads/writes inside it succeed.
- `test_capability_network.py` -- a tool without `network` is blocked from
  opening a socket to a real local TCP server; a tool with `network` connects
  and reads a real response from it.
- `test_audit_log.py` -- the hash chain verifies clean, and tampering with
  either a row's content or deleting a row is detected and pinpointed to the
  exact `seq` where verification breaks.
- `test_api.py` -- the FastAPI surface end to end: listing tools, calling a
  tool, verifying the audit chain, and confirming a 404 for unknown tools.

Every adversarial fixture in the test suite runs with a ~1 second wall-clock
budget, so the whole suite (including the fork bomb and the two infinite
loops) finishes in a few seconds.

## Known limitations

- No syscall-level isolation (no Landlock, seccomp, container, or microVM
  available in this environment) -- see "What's real vs. what isn't" above.
  A tool using raw FFI to bypass Python's `open`/`socket` could escape the
  capability guards; a tool using the standard library cannot.
- `RLIMIT_NPROC` is per-uid on this platform, not per-call -- a burst of
  concurrent calls sharing a uid share the same process-count budget.
- The audit log's hash chain proves tamper-evidence (you can detect that a
  row was altered), not tamper-*prevention* -- an attacker with raw SQLite
  write access can still edit rows, they just can't do it without
  `verify_chain()` catching it on the next check.
- Output capture is a single bounded read after the process exits, not a
  streaming cap -- a tool that both exceeds `max_output_bytes` and is killed
  for another reason (timeout/OOM) is reported by whichever happened, not
  both.
