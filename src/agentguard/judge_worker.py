"""Run the classifier stage off the tool-call path.

A local model takes seconds per tool output, too long to hold up an agent (and
longer than some agents allow a hook to run). In ``mode: background`` the engine
answers at once on its rules and hands the output to this module:

* in a long-running process (MCP proxy, SDK, framework adapters) the score is
  computed on a daemon thread;
* in a hook, where the process exits as soon as it answers, a detached worker
  process scores the output and writes the verdict into the session's state file
  and the audit log.

Either way the verdict applies to the session's later tool calls, not to the
call that produced the output. Agents usually spend seconds on the next model
turn, so the verdict is normally in place before the next action.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from .engine import Engine
    from .models import ToolCall

_PKG_PARENT = str(Path(__file__).resolve().parent.parent)


def start(engine: Engine, call: ToolCall, text: str, user_text: str) -> None:
    """Score `text` in the background; never raises."""
    try:
        folder = getattr(engine.store, "folder", None)
        if folder is None:
            threading.Thread(target=_score_quietly, args=(engine, call, text, user_text), daemon=True,
                             name="agentguard-judge").start()
        else:
            _spawn({
                "classifier": engine.classifier.config, "state_dir": str(folder),
                "audit_path": str(engine.audit.path) if engine.audit else None,
                "call": {"tool": call.tool, "args": call.args, "session_id": call.session_id,
                         "agent": call.agent, "cwd": call.cwd, "timestamp": call.timestamp, "meta": call.meta},
                "text": text, "user_text": user_text,
            })
    except Exception as exc:  # fail open to the rules
        print(f"agentguard: could not start background classifier ({exc}); using rules only", file=sys.stderr)


def _score_quietly(engine: Engine, call: ToolCall, text: str, user_text: str) -> None:
    try:
        engine.apply_background_score(call, text, user_text)
    except Exception as exc:
        print(f"agentguard: background classifier failed ({exc})", file=sys.stderr)


def _spawn(job: dict[str, Any]) -> None:
    # Import by path so this also works from the Claude Code plugin, which runs the bundled
    # source without installing the package.
    code = f"import sys; sys.path.insert(0, {_PKG_PARENT!r}); from agentguard.judge_worker import main; main()"
    kwargs: dict[str, Any] = {"stdin": subprocess.PIPE, "stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL,
                              "close_fds": True}
    if os.name == "nt":
        kwargs["creationflags"] = subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP  # type: ignore[attr-defined]
    else:
        kwargs["start_new_session"] = True
    # The hook's own stdout must not be inherited, or the agent would wait for the worker.
    proc = subprocess.Popen([sys.executable, "-c", code], **kwargs)
    assert proc.stdin is not None
    proc.stdin.write(json.dumps(job, default=str).encode())
    proc.stdin.close()


def run_job(job: dict[str, Any]) -> Any:
    from .audit import AuditLog
    from .engine import Engine
    from .models import ToolCall
    from .policy import Policy
    from .state import FileStateStore

    cfg = dict(job["classifier"])
    cfg["mode"] = "inline"
    engine = Engine(Policy(classifier=cfg), FileStateStore(job["state_dir"]),
                    AuditLog(job["audit_path"]) if job.get("audit_path") else None)
    if engine.classifier is None:
        return None
    return engine.apply_background_score(ToolCall(**job["call"]), job["text"], job.get("user_text", ""))


def main() -> None:
    try:
        run_job(json.loads(sys.stdin.read()))
    except Exception:
        pass  # detached: nowhere to report; the rules' verdict already stands


if __name__ == "__main__":
    main()
