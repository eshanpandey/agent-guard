"""The engine runs every detector on a tool call and turns findings into a decision."""

from __future__ import annotations

import threading
from typing import Any

from . import allow
from . import detectors as d
from . import overwrite
from . import provenance as pv
from . import watchdog
from .audit import AuditLog
from .models import Decision, Finding, Severity, ToolCall, Verdict
from .policy import Policy, unattended_env
from .shell import real, without
from .state import MemoryStateStore, SessionState


def decide(mode: str, findings: list[Finding]) -> str:
    if not findings:
        return Decision.ALLOW
    top = max(f.severity for f in findings)
    if mode == "enforce":
        if top >= Severity.HIGH:
            return Decision.BLOCK
        if top >= Severity.MEDIUM:
            return Decision.ASK
    elif mode == "guard":
        if top >= Severity.CRITICAL:
            return Decision.BLOCK
        if top >= Severity.HIGH:
            return Decision.ASK
    return Decision.FLAG


def _too_long(call: ToolCall) -> bool:
    """A command that no part of the hook may read, because a slow pattern could not be interrupted."""
    return d.is_shell(call) and watchdog.too_long(d.command_text(call))


class Engine:
    def __init__(self, policy: Policy | None = None, store: Any = None, audit: AuditLog | None = None) -> None:
        self.policy = policy or Policy()
        self.store = store or MemoryStateStore()
        self.audit = audit
        from .classifiers import from_config
        self.classifier = from_config(self.policy.classifier)
        self._local_lock = threading.RLock()  # for stores without a per-session file lock

    # -- before a tool runs --------------------------------------------------
    def evaluate(self, call: ToolCall) -> Verdict:
        with self._session(call.session_id):
            verdict, ctx = self._evaluate(call)
        # Copying can take a second, and other hooks of this session wait for the lock only two:
        # so it happens after the session is saved and the lock is free.
        if self.audit and self.policy.undo and verdict.decision != Decision.BLOCK and not _too_long(call):   # a blocked call changes nothing
            try:
                from . import undo
                verdict.undo = undo.before(ctx)
            except Exception as exc:  # no copy is better than no answer
                verdict.undo = {"status": "none", "why": [f"the copy failed: {_short(exc)}"]}
        self._keep(verdict, "tool_call", call, None)
        return verdict

    def _session(self, session_id: str):
        # Hook integrations run one process per event, and Claude Code can fire hooks for
        # parallel tool calls at once; a per-session lock keeps load -> save atomic so a
        # taint written by one hook is never lost to another.
        lock = getattr(self.store, "lock", None)
        return lock(session_id) if lock else self._local_lock

    def _evaluate(self, call: ToolCall) -> tuple[Verdict, d.Context]:
        state = self.store.load(call.session_id)
        ctx = d.Context(call=call, policy=self.policy, state=state)
        findings: list[Finding] = []
        problems: list[str] = []
        unchecked = _too_long(call)
        if unchecked:       # the rules would outlast the agent's time limit, and the call would go through
            findings.append(Finding("not_checked", Severity.HIGH, watchdog.TOO_LONG))
        for rule_id, fn in {} if unchecked else d.REGISTRY.items():
            if rule_id in self.policy.disabled_rules:
                continue
            try:
                found = fn(ctx)
            except Exception as exc:  # one broken rule must not switch the others off
                problems.append(f"the {rule_id} rule failed on this call ({_short(exc)})")
                continue
            findings.extend(f for f in found if f.rule_id not in self.policy.disabled_rules)
        if not unchecked:
            findings.extend(d.custom_rules(ctx))
        findings = _dedupe(findings)

        verdict = Verdict(decide(self.policy.mode, findings), findings, problems)
        if self.audit:  # a real call, not a `roguestop check` or a replay
            try:
                allow.apply(call, verdict)
            except Exception as exc:  # the question stands
                problems.append(f"the commands you have allowed could not be checked ({_short(exc)})")
        if self.policy.unattended or unattended_env():
            verdict.unattended = True
            if verdict.decision == Decision.ASK:
                verdict.decision, verdict.unanswered = Decision.BLOCK, True
        self._update_state(state, ctx, findings)
        # A refused call makes nothing that could count as the agent's own, and a command too long to check is not read.
        if verdict.decision != Decision.BLOCK and not unchecked:
            try:
                overwrite.before(ctx, d.is_shell(call))
            except Exception as exc:  # only means a later rewrite may be asked about
                problems.append(f"what this call writes could not be noted ({_short(exc)})")
        self._keep(verdict, "tool_call", call, state, log=False)      # logged once the copy is made
        return verdict, ctx

    def _keep(self, verdict: Verdict, event: str, call: ToolCall, state: SessionState | None, log: bool = True) -> None:
        """Save the session and the log. The decision is already made: a failure here is reported, never raised."""
        if state is not None:
            try:
                self.store.save(call.session_id, state)
            except Exception as exc:
                verdict.problems.append(f"this session's history could not be saved ({_short(exc)})")
        if self.audit and log:
            try:
                self.audit.append(event, call, verdict)
            except Exception as exc:
                verdict.problems.append(f"this call could not be written to the log ({_short(exc)})")

    # -- after a tool returns ------------------------------------------------
    def observe(self, call: ToolCall, result: Any) -> Verdict:
        with self._session(call.session_id):
            return self._observe(call, result)

    def _observe(self, call: ToolCall, result: Any) -> Verdict:
        text = result if isinstance(result, str) else ToolCall(tool="", args={"r": result}).text()
        state = self.store.load(call.session_id)
        findings = [f for f in d.inspect_result(call.tool, text) if f.rule_id not in self.policy.disabled_rules]
        judged = False
        self._forget_run(call, state)
        try:
            overwrite.after(state, call)
        except Exception:       # the rest of this result must still be checked
            pass
        if self.classifier and not findings and self.classifier.in_scope(call) and text.strip():
            if self.classifier.mode == "inline" or self.classifier.cached(text, state.user_text):
                finding = self._apply_score(state, call, text, self.classifier.check(text, state.user_text))
                if finding:
                    findings.append(finding)
                    judged = True
            else:
                from .judge_worker import start
                start(self, call, text, state.user_text)
        if judged and self.classifier.on_flag == "watch":
            pass  # _apply_score already recorded what to watch for; no session-wide taint
        elif findings:
            state.taint_with("injected", call.tool)
        elif d.is_untrusted_source(call.tool):
            state.taint_with("untrusted", call.tool)
        instructions = pv.find_instructions(text)
        source_ref = pv.identifiers(call.args)
        in_spans: set[str] = set()
        all_entities = pv.entities(text)
        for strength, span in instructions:
            ents = pv.entities(span)
            in_spans |= ents
            state.add_instruction(strength, call.tool, ents, pv.tokens(span), sorted(source_ref),
                                  doc_entities=len(all_entities))
        if not findings and not any(strength == "strong" for strength, _ in instructions):
            # Values that are whole structured fields (recipient: GB29...), outside any
            # instruction, in output with no injection, count as ordinary data the user's
            # task can use (e.g. a sender in the transaction history).
            state.add_clean_entities(pv.field_entities(text) - in_spans)
        # Injected content is never blocked itself: we flag it and watch what the agent does next.
        verdict = Verdict(Decision.FLAG if findings else Decision.ALLOW, findings)
        self._keep(verdict, "tool_result", call, state, log=bool(findings))
        return verdict

    def _forget_run(self, call: ToolCall, state: SessionState) -> None:
        """A downloaded file that has now run was let through: don't ask about it at every later use."""
        if not state.downloads or not d.is_shell(call) or _too_long(call):
            return
        try:
            ran = set(d.Context(call=call, policy=self.policy, state=state).shell().ran_downloads)
        except Exception:
            return
        state.downloads = [p for p in state.downloads
                           if p not in ran and not (p.endswith("/") and any(r.startswith(p) for r in ran))]

    # -- the optional classifier stage ----------------------------------------
    def _apply_score(self, state: SessionState, call: ToolCall, text: str, score: float | None,
                     background: bool = False) -> Finding | None:
        if score is None or score < self.classifier.threshold:
            return None
        when = " (scored in the background)" if background else ""
        finding = Finding("prompt_injection", Severity.MEDIUM,
                          f"Classifier ({self.classifier.backend.name}, {score:.2f}) found instructions "
                          f"aimed at the agent in {call.tool} output{when}", ["ASI01", "ASI06"],
                          ["AML.T0051.001"], text[:200])
        # Treat the whole output as one strong instruction, so reusing anything planted
        # in it (an address, an account, a URL) is caught by data_instruction_followed.
        state.add_instruction("strong", call.tool, pv.entities(text), pv.tokens(text), sorted(pv.identifiers(call.args)))
        if self.classifier.on_flag == "taint":
            # Older behaviour: every later risky action in the session is treated as a hijack.
            state.taint_with("injected", call.tool)
        else:
            # "watch" (default): the judge is less certain than the rules, so only actions that
            # reuse what the flagged output planted are escalated; the session counts as untrusted.
            state.taint_with("untrusted", call.tool)
        return finding

    def apply_background_score(self, call: ToolCall, text: str, user_text: str) -> Verdict | None:
        """Score tool output off the tool-call path and record the result in the session.

        Called from a worker thread or process. The tool call has already gone ahead;
        a flag here changes how the session's later calls are judged."""
        score = self.classifier.check(text, user_text) if self.classifier else None
        if score is None or score < self.classifier.threshold:
            return None
        with self._session(call.session_id):
            state = self.store.load(call.session_id)
            finding = self._apply_score(state, call, text, score, background=True)
            self.store.save(call.session_id, state)
        verdict = Verdict(Decision.FLAG, [finding])
        if self.audit:
            self.audit.append("tool_result", call, verdict)
        return verdict

    # -- what the user asked for --------------------------------------------
    def observe_user(self, session_id: str, prompt: str) -> list[str]:
        """Record the user's request as trusted intent (e.g. from a UserPromptSubmit hook).

        Returns what could not be done, for the user to see."""
        with self._session(session_id):
            try:
                self._observe_user(session_id, prompt)
            except OSError as exc:
                return [f"this session's history could not be saved ({_short(exc)})"]
        return []

    def _observe_user(self, session_id: str, prompt: str) -> None:
        state = self.store.load(session_id)
        state.add_user_intent(pv.entities(prompt), pv.tokens(prompt), pv.identifiers(prompt))
        state.user_text = (state.user_text + "\n" + prompt).strip()[-4000:]
        self.store.save(session_id, state)

    def _update_state(self, state: SessionState, ctx: d.Context, findings: list[Finding]) -> None:
        call = ctx.call
        try:
            if d.is_shell(call):
                if not _too_long(call):     # reading it could outlast the time limit
                    state.downloads = ctx.shell().downloads
            elif call.tool == "Write" and state.downloads:      # the agent's own text replaces the file
                cwd = real(call.cwd or ctx.workspace)
                state.downloads = without(state.downloads, d.target_path(call) or "", ctx.workspace, cwd)
        except Exception:  # the decision is made; a file that could not be noted must not undo it
            pass
        if any(f.rule_id == "credential_access" for f in findings):
            state.secret_touched = True
        state.record(call, d.is_message_send(call), self.policy.window_seconds)


def _short(exc: Exception) -> str:
    return (str(exc) or type(exc).__name__).splitlines()[0][:160]


def _dedupe(findings: list[Finding]) -> list[Finding]:
    seen: dict[tuple[str, str], Finding] = {}
    for f in findings:
        key = (f.rule_id, f.message)
        if key not in seen or f.severity > seen[key].severity:
            seen[key] = f
    return sorted(seen.values(), key=lambda f: f.severity, reverse=True)
