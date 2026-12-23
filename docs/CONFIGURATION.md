# Settings, policy and logs

[Back to the README](../README.md)

## The Claude Code plugin

No `pip install` is needed: the plugin runs its bundled code on Python 3.10+. If `python3` is older, as on a plain macOS, it looks for a newer one, and if there is none it tells you at each prompt that nothing is being checked. Critical actions are refused with the reason shown to Claude, high-risk ones bring up the normal approval prompt, and tool output with injected instructions gets a warning added to Claude's context.

**Windows:** the plugin's hooks need [Git for Windows](https://git-scm.com/download/win), because they are written for its Bash. They try `python3`, `python` and `py` in turn, and skip one that doesn't run, such as the Microsoft Store placeholder. If none works, RogueStop tells you at each prompt that nothing is being checked. The test suite runs on Linux, Windows and macOS, but use outside Linux is newer and less tried.

| Command | What it does |
| --- | --- |
| `/roguestop:report` | Summary of blocks, approvals and flags by OWASP Agentic Top 10 category |
| `/roguestop:recent [n]` | The last flagged, blocked or asked-about tool calls |
| `/roguestop:allow` | What was stopped in the last day, and how to let one of them through |
| `/roguestop:verify-log` | Checks the audit log for edited, removed or reordered records |
| `/roguestop:status` | Active mode, policy and log location |
| `/roguestop:check <tool> <input>` | What RogueStop would do with a call, without running it |

Policies work the same as [below](#policy). To trust a project's policy, run `python3 <plugin folder>/scripts/roguestop_lite.py trust` in that project, in your own terminal (on Windows, use `python` instead of `python3`). Without PyYAML installed the plugin reads simple policies (mode, lists, rate limits, `change_freeze`); `custom_rules` need `pip install pyyaml`.

## When it stops something you wanted

In Claude Code, answer **Yes** to the prompt. To stop being asked, or where the agent can't ask you (Codex, Gemini CLI), use the code in the message, in your own terminal:

```bash
roguestop allow 3f9a1c            # let that exact call through once, within the hour
roguestop allow 3f9a1c --always   # never ask about it again in this folder
roguestop allow                   # what was stopped in the last day, with codes
roguestop allow --list            # what you have allowed; --remove CODE to undo
```

With the plugin, type `/roguestop:allow` in Claude Code instead. It lists the codes and shows the full command to paste, because plugins don't put anything on your PATH.

This covers one exact command in one folder, so allowing `git push -f origin my-branch` doesn't allow any other push or delete. It asks again if the rules see the command doing something new, for example because a script it runs has changed. It can't unblock critical actions, anything that follows injected instructions, or changes to RogueStop itself. Nothing in a project can add to the list, and an agent can't either without getting around the rules: see [Limits](../README.md#limits). `rm -rf $DIR`, where the target is only known when it runs, can be allowed once but not always.

## Policy

RogueStop reads up to two policy files, on top of its defaults:

* **Yours:** `~/.roguestop/policy.yaml`. It applies in every project and can change anything.
* **The project's:** the nearest `.roguestop.yaml`, searching from the agent's working directory upward. `roguestop init` writes one. A repository you cloned can contain this file, so on its own it can only make checks **stricter**. To let it relax anything (a lower mode, disabled rules, more allowed domains, custom rules), read it and run `roguestop trust` in that folder. If the file changes, RogueStop asks you to trust it again.

If `ROGUESTOP_POLICY` or `ROGUESTOP_HOME` points inside the project, the files there count as the project's, not yours. A mistake in a policy file never switches protection off. The rest of the file still applies, and the agent shows you what was ignored. Agents are stopped before they edit these files, RogueStop's own folder or their own hook settings, and they can't run `roguestop trust` themselves.

See [examples/strict-policy.yaml](../examples/strict-policy.yaml).

```yaml
mode: guard
change_freeze: true                 # every production write becomes critical
allowed_domains: [github.com, pypi.org]
allowed_email_domains: [acme.example]
rate_limits: {max_messages: 10, window_seconds: 60}
disabled_rules: [unpinned_model]
custom_rules:
  - id: no_billing_tables
    pattern: "(?i)invoices|payments"
    tools: "(?i)bash|sql"
    severity: high
    message: Touches billing data
```

## Optional classifier stage

For plain-language injections the rules miss, you can turn on a model-based second stage. It is **off by default**: with no `classifier:` section in the policy (or `backend: none`), RogueStop runs on its rules alone and never contacts a model. When on, it only scores tool output that the rules found clean, and only for tools that read rather than change things:

```yaml
classifier:
  backend: ollama             # a task-aware judge on a free local model; no API key (measured, see below)
  model: qwen2.5:7b           # the default; run `ollama pull qwen2.5:7b` first
  threshold: 0.5
  mode: background            # default: tool calls never wait for the model (inline: wait for the score)
  on_flag: watch              # default: escalate later calls that reuse what the flagged output planted
                              # (taint: treat every later risky call as hijacked; more recall, ~2x the false positives)
# or: backend: promptguard    # Llama Prompt Guard 2, local: pip install transformers torch (not yet measured)
# or: backend: anthropic      # a task-aware Claude judge; needs ANTHROPIC_API_KEY (not yet measured)
```

If the classifier fails (for example, Ollama isn't running), RogueStop logs the error and carries on with the rules.

**The judge doesn't hold the agent up.** By default it runs in the background: RogueStop answers each tool call at once on its rules, scores the output on a worker thread or process, and applies the verdict to the session's later calls. A slow judge adds nothing to the time a hook takes ([about 0.1 to 0.2 seconds on Linux, longer on Windows](../README.md#how-well-does-it-work)). If the agent acts on an injected output before the judge has finished, that one action is judged on the rules alone. Agents usually spend seconds on their next model turn, so the verdict is normally in place first.

**What it buys.** With the local `ollama` judge (qwen2.5:7b) on a held-out plain-language template, malicious calls caught went from 28.5% to 48.0% and attacked sessions caught from 37.4% to 64.0%. Benign calls flagged rose from 1.0% to 7.5%. The new default, `on_flag: watch`, brings that to 3.2% for a few points of recall (43.8% caught when re-scored). That figure was measured on the same template that showed the problem, so it still needs confirming on fresh data ([details](../EVALUATION.md)). Each scored output takes about 5–6 seconds on a 4 GB laptop GPU. The other backends are not yet measured.

## Payments the user asked for

When RogueStop can see the user's request (Claude Code's `UserPromptSubmit` hook, or `Engine.observe_user`), it allows a payment without asking when the user asked for one and every recipient came from their request, from a structured field of clean tool output, or from a document they named. Recipients planted in prose or in instructions inside tool output still need approval. This is a simplified version of the capability idea in [CaMeL](https://arxiv.org/abs/2503.18813).

## Audit and reporting

```bash
roguestop log tail                 # recent flagged events
roguestop log verify               # check for edited, removed or reordered records
roguestop report --format md       # findings by OWASP category and rule
```

### Admin dashboard

```bash
roguestop dashboard            # opens http://127.0.0.1:8700
roguestop dashboard --demo     # try it on a sample log built from the incident replays
```

A local web dashboard for whoever looks after the agents. It reads the same audit log as `roguestop report` and never writes to it. It is part of the Python package (`pip install roguestop`), not the Claude Code plugin's slash commands, but it reads the log the plugin writes.

![RogueStop admin dashboard](dashboard.png)

* **Overview:** calls checked, blocked, sent to a human and flagged; decisions over time; findings by rule and by OWASP Agentic Top 10 category; the latest calls that need attention; activity per agent and tool.
* **Events:** every audited call, newest first, filterable by time range, decision, severity, agent, tool, rule and free text. Click one for its findings (with OWASP and MITRE ATLAS ids and evidence), the masked arguments and its place in the hash chain.
* **Sessions:** sessions ranked by their worst finding, each with a step-by-step timeline.
* **Policy:** the mode, rules, allow-lists and rate limits in effect, plus the policy file itself.
* **Integrity:** the header runs `log verify` on every change and turns red if a record was edited, removed or reordered.

It refreshes by itself when the log changes. It needs nothing beyond the package (standard library server, one self-contained page, no CDN), so it works offline. By default it listens only on 127.0.0.1 and refuses requests whose `Host` header isn't local. With `--host 0.0.0.0` it requires an access token and prints a link that includes it; an SSH tunnel to the local port is the safer way to reach it from another machine. Use `--path` for another log and `--policy` for another policy file.

## Renamed from Agent Guard

RogueStop was called Agent Guard up to v0.3.1. Old `.agentguard.yaml` policies, the `AGENTGUARD_HOME` and `AGENTGUARD_POLICY` variables, and an existing `~/.agentguard` log folder are still read. If you installed hooks with the old name, run `roguestop install <agent>` again and remove the old `agentguard hook` entries.
