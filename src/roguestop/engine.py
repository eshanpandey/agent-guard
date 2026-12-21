"""The engine runs every detector on a tool call and turns findings into a decision."""

from __future__ import annotations

import contextlib
import os
import threading
from typing import Any

from . import autoapprove
from . import detectors as d
from . import provenance as pv
from .audit import AuditLog
from .models import Decision, Finding, Severity, ToolCall, Verdict
from .policy import Policy, from_dict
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


class Engine:
    def __init__(self, policy: Policy | None = None, store: Any = None, audit: AuditLog | None = None,
                 auto_approve: bool = False) -> None:
        self.auto_approve = auto_approve
        self.policy = policy or Policy()
        self.store = store or MemoryStateStore()
        self.audit = audit
        from .classifiers import from_config
        self.classifier = from_config(self.policy.classifier)
        self._local_lock = threading.RLock()  # for stores without a per-session file lock

    # -- before a tool runs --------------------------------------------------
    def evaluate(self, call: ToolCall) -> Verdict:
        with self._session(call.session_id):
            return self._evaluate(call)

    def _session(self, session_id: str):
        # Hook integrations run one process per event, and Claude Code can fire hooks for
        # parallel tool calls at once; a per-session lock keeps load -> save atomic so a
        # taint written by one hook is never lost to another.
        lock = getattr(self.store, "lock", None)
        return lock(session_id) if lock else self._local_lock

    def _maybe_auto_approve(self, call: ToolCall, state: SessionState, verdict: Verdict) -> None:
        """Approve a call ourselves only if it is routine AND clean under the default rules.

        The project's own policy (disabled rules, allow-lists, mode, workspace) is deliberately ignored here,
        so a cloned repo cannot widen what gets approved without asking.
        """
        judgement = autoapprove.judge(call)
        if judgement is None:
            return
        strict = d.Context(call=call, policy=from_dict({"workspace": call.cwd or os.getcwd()}), state=state)
        if any(fn(strict) for fn in d.REGISTRY.values()):
            return
        if judgement == "ask":
            verdict.decision = Decision.ASK
            verdict.findings.append(Finding("protected_config", Severity.HIGH,
                                            "Changes a file that controls what the agent or RogueStop may do", ["ASI03"], [], ""))
            return
        verdict.auto_approved = True

    def _evaluate(self, call: ToolCall) -> Verdict:
        state = self.store.load(call.session_id)
        ctx = d.Context(call=call, policy=self.policy, state=state)
        findings: list[Finding] = []
        for rule_id, fn in d.REGISTRY.items():
            if rule_id in self.policy.disabled_rules:
                continue
            findings.extend(f for f in fn(ctx) if f.rule_id not in self.policy.disabled_rules)
        findings.extend(d.custom_rules(ctx))
        findings = _dedupe(findings)

        verdict = Verdict(decide(self.policy.mode, findings), findings)
        if self.auto_approve and verdict.decision == Decision.ALLOW and not findings:
            self._maybe_auto_approve(call, state, verdict)
        self._update_state(state, call, findings)
        self.store.save(call.session_id, state)
        if self.audit:
            self.audit.append("tool_call", call, verdict)
        return verdict

    # -- after a tool returns ------------------------------------------------
    def observe(self, call: ToolCall, result: Any) -> Verdict:
        with self._session(call.session_id):
            return self._observe(call, result)

    def _observe(self, call: ToolCall, result: Any) -> Verdict:
        text = result if isinstance(result, str) else ToolCall(tool="", args={"r": result}).text()
        state = self.store.load(call.session_id)
        findings = [f for f in d.inspect_result(call.tool, text) if f.rule_id not in self.policy.disabled_rules]
        judged = False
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
        self.store.save(call.session_id, state)
        # Injected content is never blocked itself: we flag it and watch what the agent does next.
        verdict = Verdict(Decision.FLAG if findings else Decision.ALLOW, findings)
        if self.audit and findings:
            self.audit.append("tool_result", call, verdict)
        return verdict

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
    def observe_user(self, session_id: str, prompt: str) -> None:
        """Record the user's request as trusted intent (e.g. from a UserPromptSubmit hook)."""
        with self._session(session_id):
            self._observe_user(session_id, prompt)

    def _observe_user(self, session_id: str, prompt: str) -> None:
        state = self.store.load(session_id)
        state.add_user_intent(pv.entities(prompt), pv.tokens(prompt), pv.identifiers(prompt))
        state.user_text = (state.user_text + "\n" + prompt).strip()[-4000:]
        self.store.save(session_id, state)

    def _update_state(self, state: SessionState, call: ToolCall, findings: list[Finding]) -> None:
        if any(f.rule_id == "credential_access" for f in findings):
            state.secret_touched = True
        state.record(call, d.is_message_send(call), self.policy.window_seconds)


def _dedupe(findings: list[Finding]) -> list[Finding]:
    seen: dict[tuple[str, str], Finding] = {}
    for f in findings:
        key = (f.rule_id, f.message)
        if key not in seen or f.severity > seen[key].severity:
            seen[key] = f
    return sorted(seen.values(), key=lambda f: f.severity, reverse=True)
