"""Answer before the agent gives up on the hook.

An agent lets a tool call through when its hook runs out of time (10 seconds for Claude Code), so a call
that is slow to check is a call that is not checked. Past `seconds()`, the hook answers without finishing
and ends the process.
"""

from __future__ import annotations

import os
import signal
import threading
from contextlib import contextmanager
from typing import Callable, Iterator

from .models import Decision, Finding, Severity, Verdict
from .policy import forget_seen, seen_unattended, unattended_env

LONGEST = 8.0       # the most ROGUESTOP_DEADLINE can ask for: later than the agent's own limit is no backstop
SECONDS = 6.0       # leaves room to start Python, which takes a second or more on a slow Windows machine
MESSAGE = "Took too long to check this call, so it has not been checked"


def seconds() -> float:
    try:
        set_to = float(os.environ.get("ROGUESTOP_DEADLINE", ""))
    except ValueError:
        return SECONDS
    return min(set_to, LONGEST) if set_to > 0 else SECONDS


_mode = ""          # the policy's mode, once it has been read


def note_mode(mode: str) -> None:
    global _mode
    _mode = mode


def monitoring() -> bool:
    """True only if the policy was read and says `monitor`. Reading it now could take as long again."""
    return _mode == "monitor"


def unchecked() -> Verdict:
    """A question, or a refusal when the policy says nobody is there to answer one."""
    verdict = Verdict(Decision.ASK, [Finding("not_checked", Severity.HIGH, MESSAGE)])
    if seen_unattended() or unattended_env():
        verdict.decision, verdict.unattended, verdict.unanswered = Decision.BLOCK, True, True
    return verdict


@contextmanager
def deadline(give_up: Callable[[], int]) -> Iterator[None]:
    """Run the block. If it is still running after `seconds()`, call `give_up` and exit with what it returns."""
    def fire(*_: object) -> None:
        code = 0
        try:
            code = give_up()
        finally:
            os._exit(code)      # `finally` blocks and `except Exception` must not turn this back into an allow

    note_mode("")
    forget_seen()
    limit = seconds()
    if hasattr(signal, "setitimer") and threading.current_thread() is threading.main_thread():
        # A signal also interrupts a single slow regular expression, which a thread would have to wait for.
        before = signal.signal(signal.SIGALRM, fire)
        signal.setitimer(signal.ITIMER_REAL, limit)
        try:
            yield
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, before)
    else:       # Windows
        answering = threading.Lock()        # one of the two answers, never both

        def late() -> None:
            if answering.acquire(blocking=False):
                fire()

        timer = threading.Timer(limit, late)
        timer.daemon = True
        timer.start()
        try:
            yield
        finally:
            if answering.acquire(blocking=False):
                timer.cancel()
            else:
                timer.join()        # it is answering, and ends the process
