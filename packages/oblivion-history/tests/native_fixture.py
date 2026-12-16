import json
from pathlib import Path
import sqlite3
import uuid

from oblivion_history.portable import VERSIONS, encode, reference


def vault(root):
    root = Path(root).resolve()
    for name in ("home", "state", "workspace", "imports"):
        (root / name).mkdir(mode=0o700, parents=True, exist_ok=True)
    return root


def codex(root, *, text="Synthetic native conversation", identity=None):
    identity = identity or str(uuid.uuid4())
    directory = root / "home/.codex/sessions/2026/11/04"
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    rows = [
        {"type": "session_meta", "timestamp": "2026-11-04T12:00:00Z", "payload": {"id": identity, "cwd": "/vault/workspace/project", "timestamp": "2026-11-04T12:00:00Z", "history_mode": "paginated", "cli_version": VERSIONS["codex"], "base_instructions": {"text": "Original native instructions"}}},
        {"type": "event_msg", "timestamp": "2026-11-04T12:01:00Z", "payload": {"type": "user_message", "message": text}},
        {"type": "response_item", "timestamp": "2026-11-04T12:01:01Z", "payload": {"type": "reasoning", "encrypted_content": "native-provider-signature"}},
        {"type": "response_item", "timestamp": "2026-11-04T12:01:02Z", "payload": {"type": "function_call", "name": "exec_command", "arguments": "{\"cmd\":\"printf hi\"}", "call_id": "original-tool-id"}},
        {"type": "response_item", "timestamp": "2026-11-04T12:01:03Z", "payload": {"type": "function_call_output", "output": "hi", "call_id": "original-tool-id"}},
    ]
    rows = [{"ordinal": index, **row} for index, row in enumerate(rows)]
    path = directory / ("rollout-2026-11-04T12-00-00-" + identity + ".jsonl")
    path.write_text("".join(encode(row) + "\n" for row in rows))
    return reference("codex", identity), path, rows


def codex_exec(root, *, completed, identity=None):
    """The records pinned Codex 0.159.2 writes for one `codex exec` turn.

    Each turn snapshots its context in a world_state record before turn_context;
    a completed response adds a token_usage_record. Offline or not logged in,
    the turn ends when interrupted. Content here is synthetic.
    """
    identity = identity or str(uuid.uuid4())
    turn = str(uuid.uuid4())
    cwd = "/vault/workspace"
    usage = {"input_tokens": 10, "cached_input_tokens": 0, "cache_write_input_tokens": 0, "output_tokens": 1, "reasoning_output_tokens": 0, "total_tokens": 11}
    rows = [
        {"type": "session_meta", "payload": {"session_id": identity, "id": identity, "timestamp": "2026-12-16T17:31:39.959Z", "cwd": cwd, "runtime_workspace_roots": [cwd], "originator": "codex_exec", "cli_version": VERSIONS["codex"], "source": "exec", "thread_source": "user", "model_provider": "openai", "history_mode": "paginated", "context_window": {"window_id": str(uuid.uuid4())}}},
        {"type": "event_msg", "payload": {"type": "task_started", "turn_id": turn, "root_turn_id": turn, "started_at": 1797442300, "model_context_window": 258400, "collaboration_mode_kind": "default"}},
        {"type": "response_item", "payload": {"type": "message", "id": "msg_" + str(uuid.uuid4()), "role": "developer", "content": [{"type": "input_text", "text": "<multi_agent_mode>Synthetic developer instructions</multi_agent_mode>"}]}},
        {"type": "world_state", "payload": {"full": True, "state": {"environments": {"environments": {"local": {"cwd": cwd, "status": "available", "shell": "bash"}}}, "model": "synthetic-model", "skills": {}}}},
        {"type": "turn_context", "payload": {"turn_id": turn, "root_turn_id": turn, "cwd": cwd, "workspace_roots": [cwd], "approval_policy": "never", "sandbox_policy": {"type": "read-only"}}},
        {"type": "response_item", "payload": {"type": "message", "id": "msg_" + str(uuid.uuid4()), "role": "user", "content": [{"type": "input_text", "text": "say hi\n"}]}},
        {"type": "event_msg", "payload": {"type": "item_completed", "thread_id": identity, "turn_id": turn, "item": {"type": "UserMessage", "id": str(uuid.uuid4()), "content": [{"type": "text", "text": "say hi\n", "text_elements": []}]}}},
    ]
    if completed:
        rows += [
            {"type": "response_item", "payload": {"type": "message", "id": "msg_synthetic", "role": "assistant", "content": [{"type": "output_text", "text": "hi"}]}},
            {"type": "token_usage_record", "payload": {"thread_id": identity, "turn_id": turn, "session_id": identity, "root_turn_id": turn, "response_id": "resp_synthetic", "usage": usage, "turn_token_usage": usage, "thread_token_usage": usage}},
            {"type": "event_msg", "payload": {"type": "token_count", "info": {"total_token_usage": usage, "last_token_usage": usage, "model_context_window": 258400}}},
            {"type": "event_msg", "payload": {"type": "task_complete", "turn_id": turn, "last_agent_message": "hi"}},
        ]
    else:
        rows += [
            {"type": "response_item", "payload": {"type": "message", "id": "msg_" + str(uuid.uuid4()), "role": "developer", "content": [{"type": "input_text", "text": "<turn_aborted>\nThe previous turn was interrupted on purpose.\n</turn_aborted>"}]}},
            {"type": "event_msg", "payload": {"type": "turn_aborted", "turn_id": turn, "reason": "interrupted"}},
        ]
    rows = [{"timestamp": "2026-12-16T17:31:40.000Z", "ordinal": index, **row} for index, row in enumerate(rows)]
    directory = root / "home/.codex/sessions/2026/12/16"
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    path = directory / ("rollout-2026-12-16T18-31-39-" + identity + ".jsonl")
    path.write_text("".join(encode(row) + "\n" for row in rows))
    return reference("codex", identity), path, rows


# The columns of Codex 0.159.2's state_5.sqlite that the reader uses, plus
# source-only columns that must never be exported.
CODEX_SCHEMA = """
CREATE TABLE _sqlx_migrations(version INTEGER,success INTEGER);
INSERT INTO _sqlx_migrations VALUES(58,1);
CREATE TABLE threads(
 id TEXT PRIMARY KEY,rollout_path TEXT NOT NULL,created_at INTEGER NOT NULL,updated_at INTEGER NOT NULL,
 created_at_ms INTEGER,updated_at_ms INTEGER,recency_at INTEGER NOT NULL,recency_at_ms INTEGER NOT NULL,
 source TEXT NOT NULL,model_provider TEXT NOT NULL,cwd TEXT NOT NULL,title TEXT NOT NULL,cli_version TEXT,
 history_mode TEXT NOT NULL,name TEXT,preview TEXT NOT NULL,first_user_message TEXT NOT NULL,tokens_used INTEGER,
 archived INTEGER,archived_at INTEGER,originator TEXT,thread_source TEXT,agent_nickname TEXT,agent_role TEXT,
 agent_path TEXT,sandbox_policy TEXT NOT NULL,approval_mode TEXT NOT NULL,creator_account_id TEXT);
CREATE TABLE thread_attachments(id TEXT PRIMARY KEY,thread_id TEXT,attachment_type TEXT,identity_key TEXT,payload TEXT,created_at INTEGER);
CREATE TABLE auth(token TEXT);
"""


def codex_state(root, rollouts, **values):
    """The native thread rows `codex exec` writes for these rollouts."""
    connection = sqlite3.connect(root / "home/.codex/state_5.sqlite")
    connection.executescript(CODEX_SCHEMA)
    for path in rollouts:
        meta = json.loads(path.read_text().splitlines()[0])["payload"]
        thread = {
            "id": meta["id"], "rollout_path": "/vault/home/.codex/" + path.relative_to(root / "home/.codex").as_posix(),
            "created_at": 1797442299, "updated_at": 1797442319, "created_at_ms": 1797442299952, "updated_at_ms": 1797442319105,
            "recency_at": 1797442300, "recency_at_ms": 1797442300251, "source": "exec", "model_provider": "openai",
            "cwd": meta["cwd"], "title": "say hi", "cli_version": VERSIONS["codex"], "history_mode": "paginated", "name": None,
            "preview": "say hi", "first_user_message": "say hi", "tokens_used": 0, "archived": 0, "archived_at": None,
            "originator": "codex_exec", "thread_source": "user", "agent_nickname": None, "agent_role": None, "agent_path": None,
            "sandbox_policy": '{"type":"read-only"}', "approval_mode": "never", "creator_account_id": None, **values,
        }
        connection.execute("INSERT INTO threads(" + ",".join(thread) + ") VALUES(" + ",".join("?" for _ in thread) + ")", tuple(thread.values()))
    connection.commit()
    connection.close()


def claude(root, *, identity=None):
    identity = identity or str(uuid.uuid4())
    directory = root / "home/.claude/projects/-vault-workspace-project"
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    rows = [
        {"type": "user", "uuid": str(uuid.uuid4()), "parentUuid": None, "sessionId": identity, "version": VERSIONS["claude"], "cwd": "/vault/workspace/project", "timestamp": "2026-11-04T12:00:00Z", "message": {"role": "user", "content": "Native Claude question"}},
        {"type": "assistant", "uuid": str(uuid.uuid4()), "parentUuid": "original-parent", "sessionId": identity, "version": VERSIONS["claude"], "cwd": "/vault/workspace/project", "message": {"role": "assistant", "content": [{"type": "thinking", "thinking": "native thinking", "signature": "original-signature"}, {"type": "tool_use", "id": "claude-tool", "name": "Bash", "input": {"command": "printf hi"}}], "stop_reason": "tool_use"}},
        # Records that Claude Code 2.1.302 adds for each request.
        {"type": "attachment", "uuid": str(uuid.uuid4()), "parentUuid": None, "isSidechain": False, "sessionId": identity, "version": VERSIONS["claude"], "cwd": "/vault/workspace/project", "attachment": {"type": "date"}},
        {"type": "api-request-shape", "sessionId": identity, "version": VERSIONS["claude"], "shapeHash": "shape", "shape": {}},
        {"type": "api-request-blob", "sessionId": identity, "hash": "blob", "message": {"role": "user"}},
        {"type": "api-request", "sessionId": identity, "version": VERSIONS["claude"], "id": str(uuid.uuid4()), "shapeHash": "shape", "params": {}},
        {"type": "atis-latch", "sessionId": identity, "atis": ""},
        {"type": "cost-state", "sessionId": identity, "totalCostUSD": 0},
        {"type": "custom-title", "sessionId": identity, "customTitle": "Claude research"},
    ]
    path = directory / (identity + ".jsonl")
    path.write_text("".join(encode(row) + "\n" for row in rows))
    return reference("claude", identity), path, rows


def opencode(root):
    directory = root / "state/opencode"
    directory.mkdir(mode=0o700, parents=True)
    database = directory / "opencode.db"
    identity = "ses_nativeExample123"
    connection = sqlite3.connect(database)
    connection.executescript('''
CREATE TABLE session_v2(id TEXT PRIMARY KEY,version TEXT,directory TEXT,title TEXT,cost REAL,tokens_input INTEGER,tokens_output INTEGER,tokens_reasoning INTEGER,tokens_cache_read INTEGER,tokens_cache_write INTEGER,time_created INTEGER,time_updated INTEGER,parent_id TEXT,agent TEXT,idle_outcome TEXT,model TEXT,fork_session_id TEXT,fork_boundary TEXT);
CREATE TABLE session_message(id TEXT PRIMARY KEY,session_id TEXT,type TEXT,seq INTEGER,data TEXT);
CREATE TABLE auth(token TEXT);
''')
    connection.execute("INSERT INTO auth VALUES(?)", ("PROFILE-CREDENTIAL-CANARY",))
    connection.execute("INSERT INTO session_v2 VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", (identity, VERSIONS["opencode2"], str(root / "workspace/project"), "Native OpenCode chat", 0, 1, 2, 3, 0, 0, 1, 2, None, "build", "succeeded", json.dumps({"id": "model", "providerID": "provider"}), None, None))
    message = {"time": {"created": 1}, "text": "Native OpenCode question"}
    connection.execute("INSERT INTO session_message VALUES(?,?,?,?,?)", ("msg_nativeExample123", identity, "user", 1, encode(message)))
    connection.commit(); connection.close()
    return reference("opencode2", identity), database


def codex_index(root, logical, physical):
    """A current native metadata row; no source runtime configuration is portable."""
    from oblivion_history.codex_index import restore

    relative = physical.relative_to(root / "home/.codex").as_posix()
    thread = {
        "id": logical, "rollout_path": relative, "created_at": 1793793600, "updated_at": 1793793660,
        "created_at_ms": 1793793600000, "updated_at_ms": 1793793660000,
        "recency_at": 1793793660, "recency_at_ms": 1793793660000,
        "source": "cli", "model_provider": "openai", "cwd": "/vault/workspace/project",
        "title": "Authoritative native title", "cli_version": VERSIONS["codex"],
        "history_mode": "paginated", "name": None, "preview": "Native question", "first_user_message": "Native question",
        "tokens_used": 0, "archived": 0, "archived_at": None, "originator": None,
        "thread_source": None, "agent_nickname": None, "agent_role": None, "agent_path": None,
    }
    restore(root, [{"type": "codex-index", "version": 1, "thread": thread, "attachments": []}])
