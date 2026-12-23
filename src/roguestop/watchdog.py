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
from .policy import unattended_env

SECONDS = 6.0       # leaves room to start Python, which takes a second or more on a slow Windows machine
MESSAGE = "Took too long to check this call, so it has not been checked"


def seconds() -> float:
    try:
        set_to = float(os.environ.get("ROGUESTOP_DEADLINE", ""))
    except ValueError:
        return SECONDS
    return set_to if 0 < set_to < 600 else SECONDS


def unchecked(unattended: bool = False) -> Verdict:
    """A question, or a refusal when the policy says nobody is there to answer one."""
    verdict = Verdict(Decision.ASK, [Finding("not_checked", Severity.HIGH, MESSAGE)])
    if unattended or unattended_env():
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
        # Only one of the two may answer. Whoever takes this first does: once the timer has it, the block
        # that finishes late waits here until the process ends, so it can't cut that answer off or add to it.
        answering = threading.Lock()

        def late() -> None:
            if answering.acquire(blocking=False):
                fire()

        timer = threading.Timer(limit, late)
        timer.daemon = True
        timer.start()
        try:
            yield
        finally:
            timer.cancel()
            answering.acquire()
