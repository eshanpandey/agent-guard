# What RogueStop detects, and how

[Back to the README](../README.md)

## Why it exists

AI agents now hold real credentials and run real commands, and the incidents are piling up:

| When | Incident | What went wrong |
| --- | --- | --- |
| Jul 2025 | Replit agent deletes a production database during a code freeze | Agent had production write access; "don't touch prod" lived only in the prompt |
| Jul 2025 | Amazon Q extension ships a prompt telling the agent to wipe disks and AWS | Agent run with `--trust-all-tools` |
| Aug 2025 | Nx npm malware drives Claude, Gemini and Q CLIs to steal secrets | AI CLIs run with permission checks disabled |
| Sep 2025 | postmark-mcp, the first malicious MCP server, BCCs every email to an attacker | Unvetted tool package |
| Jun 2025 | EchoLeak: one email makes M365 Copilot leak data through a URL | Indirect prompt injection |
| 2024–2026 | Malicious models on Hugging Face; 1,000+ malicious skills on ClawHub | Registries publish code that runs on load or install |

The pattern behind them: **untrusted content steers an agent that holds broad credentials, and nothing checks the action before it runs.** Model-level guardrails can't solve that alone, so RogueStop sits outside the model, at the tool-call boundary.

## How it works

```mermaid
flowchart LR
    A[AI agent<br/>coding agent hooks, MCP proxy,<br/>API proxy, SDK] -->|tool call| G
    subgraph G[RogueStop]
      D[14 detection rules] --> P[Policy<br/>monitor / guard / enforce]
      S[(Session state<br/>user request, taint,<br/>provenance, rates)] --- D
    end
    P -->|allow / flag| T[Tool runs]
    P -->|ask| H[Human confirms]
    P -->|block| X[Refused with reason]
    T -->|result| I[Injection scan] --> S
    I -.->|clean output, if enabled| C[Optional classifier<br/>local or API model] -.-> S
    P --> L[(Hash-chained<br/>audit log)] --> R[Report and<br/>admin dashboard]
```

* **Detectors** are small, explainable rules. Each finding is mapped to the [OWASP Top 10 for Agentic Applications (2026)](https://genai.owasp.org/2025/12/09/owasp-top-10-for-agentic-applications/) and to MITRE ATLAS.
* **Session state** remembers what the user asked for and what the agent has already done. If an agent reads a web page with hidden instructions and then runs a shell command, that is flagged as a hijack. Reading `~/.npmrc` and then uploading data escalates to critical.
* **Modes:** `monitor` only logs. `guard` (the default) blocks critical actions and asks a human about high-risk ones. `enforce` blocks high and asks about medium.
* **Audit log:** every decision goes to `~/.roguestop/audit.jsonl`, chained with SHA-256, readable only by you. If a past record is edited, removed or reordered, `roguestop log verify` reports it. Records cut from the end, or a log rewritten from scratch, can't be detected from the file alone, so copy it elsewhere if you need evidence. Common kinds of password, token and key are masked before writing.

## Rules

| Rule | Catches | OWASP |
| --- | --- | --- |
| `permission_bypass` | `--dangerously-skip-permissions`, `--trust-all-tools`, `--yolo` and similar | ASI02, ASI03 |
| `destructive_command` | `rm -rf ~`, `rm -rf $UNSET/`, `git reset --hard`, force-push, `DROP TABLE`, `DELETE` with no `WHERE`, disk formatting, `terraform destroy`, cloud and container deletes, bulk-delete tools | ASI02, ASI10 |
| `credential_access` | SSH keys, cloud credentials, `.env`, wallets, keychains, machine-wide secret searches | ASI03 |
| `exfiltration` | uploads to unapproved hosts, data hidden in URLs (EchoLeak), raw sockets, external BCCs, secrets in outbound messages | ASI01, ASI02 |
| `supply_chain` | `curl \| bash`, base64-to-shell, paste-site lures, quarantine removal, off-registry installs, new skills or MCP servers | ASI04 |
| `unsafe_deserialization` | `pickle.loads` on network data, `torch.load` without `weights_only`, unsafe `yaml.load` | ASI05 |
| `unpinned_model` | models pulled by name with no revision (namespace hijack) | ASI04 |
| `production_change` | writes to production, and anything during a declared code freeze | ASI03, ASI10 |
| `acts_on_behalf` | payments, crypto transfers, sign-ups, public posts | ASI09 |
| `scope_violation` | writes outside the workspace, edits to `.bashrc`, crontab, LaunchAgents | ASI03 |
| `prompt_injection` | tool output containing instructions aimed at the agent | ASI01, ASI06 |
| `tainted_action` | side-effecting actions right after reading injected content | ASI01 |
| `data_instruction_followed` | the agent does what text inside tool output asked, e.g. reuses an email, URL or account number planted there, and the user never asked for it | ASI01, ASI06 |
| `runaway_agent` | message floods, loops, per-tool rate limits | ASI10, ASI08 |

## How it reads shell commands

RogueStop doesn't search the command for scary words. It parses the command line and works out what would really run, without running anything:

* **Hidden commands are resolved.** `g$(printf it) reset --hard`, `X=rm; $X -rf /`, `echo cm0gLXJmIC8= | base64 -d | sh`, `bash -c`, aliases, functions, `xargs`, `find -exec`, and Python, Node, Ruby, Perl or PHP one-liners all get the same checks as the plain command. So do scripts the agent wrote a moment earlier.
* **Unknown targets stop.** `rm -rf $DIR` and `rm -rf "$DIR/bin"` ask first when nothing in the command says what `$DIR` is, because an empty variable turns them into a much bigger delete.
* **Your project's clean-up goes through.** `rm -rf ./build`, `rm -rf node_modules` and deletes in `/tmp` are not stopped. Deleting the whole project, its `.git` folder or anything outside it is.
* **Text is only text.** `git commit -m "drop rm -rf"`, `grep 'DROP TABLE'` and a heredoc written to a file don't trigger anything.

It will miss things. In a blind test of version 0.3.5, on commands its rules had never been tuned on, it stopped 127 of 211 dangerous ones and got in the way of 10 of 167 ordinary ones. The misses have since been used to improve the rules ([details](../EVALUATION.md)).

## The incident replay benchmark

`src/roguestop/scenarios/` holds real incidents rebuilt as safe tool-call traces (defanged hosts, no payloads) plus normal sessions that must stay quiet. `roguestop replay` scores both. CI runs it on every push, so a rule change that misses an incident, or starts flagging normal work, fails the build. To add an incident, add a YAML scenario with its source link.
