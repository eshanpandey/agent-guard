"""Sample audit log for trying the dashboard: the replay scenarios, run through
the real engine and written to a real hash-chained log, spread over the last day."""

from __future__ import annotations

import random
import time
from pathlib import Path

from ..audit import AuditLog
from ..engine import Engine
from ..models import ToolCall
from ..policy import from_dict
from ..replay import WORKSPACE, _fill, load_scenarios
from ..state import MemoryStateStore

AGENTS = ("claude-code", "codex", "gemini-cli", "copilot", "mcp-proxy", "sdk")


def write_demo_log(path: str | Path, seed: int = 7, now: float | None = None, benign_copies: int = 3) -> Path:
    """Write a demo log to `path` (replacing it) and return the path."""
    path = Path(path)
    if path.exists():
        path.unlink()
    rng = random.Random(seed)
    now = time.time() if now is None else now
    log = AuditLog(path)
    scenarios = load_scenarios()
    # Normal work outnumbers incidents in real life, so repeat the benign sessions.
    runs = [sc for sc in scenarios if sc.get("kind") != "benign"]
    runs += [sc for sc in scenarios if sc.get("kind") == "benign"] * benign_copies
    starts = sorted(now - rng.uniform(600, 23 * 3600) for _ in runs)
    rng.shuffle(runs)
    jobs = []
    for n, (sc, start) in enumerate(zip(runs, starts)):
        jobs.append((start, n, sc))
    # Write in time order so the chain reads like a real day.
    calls = []
    for start, n, sc in jobs:
        policy = from_dict({"workspace": WORKSPACE, **(sc.get("policy") or {})})
        agent = AGENTS[n % len(AGENTS)]
        session = f"{agent}-{sc['id']}-{n:02d}"
        t = start
        for step in sc.get("steps", []):
            for i in range(int(step.get("repeat", 1))):
                t += rng.uniform(2, 40)
                spec = _fill(step["call"], i)
                calls.append((t, n, policy, ToolCall(tool=spec["tool"], args=spec.get("args") or {}, session_id=session,
                                                     agent=agent, cwd=WORKSPACE, timestamp=t),
                              _fill(step["result"], i) if "result" in step else None))
    calls.sort(key=lambda c: (c[0], c[1]))
    engines: dict[int, Engine] = {}
    store = MemoryStateStore()
    for _, n, policy, call, result in calls:
        eng = engines.setdefault(n, Engine(policy, store, audit=log))
        eng.evaluate(call)
        if result is not None:
            eng.observe(call, result)
    return path
