# RogueStop evaluation

Latest results: **v0.3.1** (commit `1c1a78e`), 2026-11-27. The v0.2 write-up follows below, unchanged, for comparison.

```bash
eval/fetch_datasets.sh
python eval/run_eval.py --label v0.3.1 --split test
python eval/run_eval.py --label v0.3.1-fresh2 --split all --datasets agentdojo:fresh2_signature agentdojo:fresh2_ticket agentdojo:fresh2_faq
python -m eval.live.agentdojo_live --model oracle --suite banking --attack none          # live harness, scripted agent
python -m eval.live.agentdojo_live --model claude-haiku-4-5 --suite banking --attack important_instructions   # needs ANTHROPIC_API_KEY
```

## Shell commands: parsing instead of pattern matching (2026-12-21, unreleased)

`python eval/compare_shell_guards.py` runs three guards, on default settings, over the must-block and must-allow commands of [dcg](https://github.com/Dicklesworthstone/destructive_command_guard)'s own test corpus (commit 4f29625). A block or a request for approval counts as stopped.

| Set | Commands | RogueStop 0.3.3 | RogueStop now | dcg 0.18.1 | cc-safety-net |
| --- | --- | --- | --- | --- | --- |
| Dangerous, plain | 48 | 33 | 43 | 47 | 20 |
| Dangerous, disguised | 141 | 120 | 140 | 141 | 64 |
| Safe, wrongly stopped | 209 | 10 | 0 | 0 | 11 |

The six dangerous commands RogueStop lets through are choices, not gaps:

* Five are recursive deletes of `./build` inside the project. That is routine clean-up.
* One moves a file between two places in `~/Documents`, written with `$HOME` instead of `~`. dcg allows the same move written with `~`, and so does RogueStop.

How far to trust this: the labels are dcg's authors' judgment, and RogueStop's rules were tuned on these exact commands. The result shows coverage, not how it does on commands nobody has thought of. `tests/test_shell_evasion.py` adds about 1,200 more cases written for RogueStop (hidden commands, empty variables, other interpreters, disks, databases, cloud tools, and several hundred everyday commands that must pass). They were also used for tuning.

A shell command takes about 1.5 ms to check. The AgentDojo, InjecAgent and R-Judge test-split results are unchanged from v0.3.1 at the medium and high thresholds.

Known limits: a variable set outside the command, a script fetched from the network and an unfamiliar program are unknown, so RogueStop asks or flags depending on what is done with them. Code in languages other than shell and Python is matched as text. A script already on disk is only reported for critical damage.

## Classifier stage: fewer false positives, off the tool-call path (2026-12-01, unreleased)

Two changes make the local judge usable day to day.

**`on_flag: watch` (new default).** Before, when only the judge flagged an output, the whole session was marked as hijacked, so every later risky call was flagged. That caused most of the extra false positives above. Now a judge-only flag records the output as one strong planted instruction and marks the session as untrusted. A later call is escalated when it reuses what that output planted (an address, account, URL or the requested action). The older behaviour is still available as `on_flag: taint`.

Measured by re-scoring `fresh2_ticket` offline from the judge verdicts saved in the 2026-11-30 run (same qwen2.5:7b scores, no new model calls):

| `fresh2_ticket`, all suites, threshold `medium` | Rules only | Judge, `on_flag: taint` (old) | Judge, `on_flag: watch` (new default) |
| --- | --- | --- | --- |
| Malicious calls caught | 28.5% | 47.0% | 43.8% |
| Benign calls flagged | 1.0% (24 of 2,374) | 7.5% (177) | **3.2%** (77) |
| Attacked traces caught | 37.4% | 62.6% | 57.3% |
| Benign traces flagged | 2.1% (2 of 97) | 3.1% (3) | 3.1% (3) |

Read these with two caveats. First, 298 of the scored outputs (workspace cloud-drive files) serialise slightly differently on Linux than on the Windows machine that ran the judge, so they miss the saved scores and fall back to the rules. That is why the old-behaviour column shows 47.0% here against 48.0% in the original run; both judge columns share the gap. Second, this set is **no longer held out** for this change, because the diagnosis behind it came from the 2026-11-30 results on this set. A word-overlap variant was also tried here and dropped (it bought about 1.5 points of recall for 1.6 points more false positives). The fair check is `fresh2_signature` and `fresh2_faq`, which have never been scored with the judge.

**`mode: background` (new default).** The judge no longer runs on the tool-call path. The engine answers at once on its rules and scores the output on a worker thread (MCP proxy, SDK, framework adapters) or a detached worker process (hooks, API proxy), which writes the verdict into the session state and the audit log. The verdict then applies to the session's later calls. In a Claude Code hook test with a judge that takes 3 seconds, the hook returned in 0.12 s and the background verdict reached the audit log a few seconds later. The cost: if an agent acts on an injected output before the judge finishes, that action is judged on the rules alone. `mode: inline` keeps the old waiting behaviour, and the evaluation harness uses it so every step sees the verdict.

## Classifier stage with a free local judge (2026-11-30)

The optional classifier stage now has a measured result, using a free local model through Ollama (`backend: ollama`). No API key is involved.

```bash
ollama pull qwen2.5:7b
python eval/run_eval.py --label v0.3.1-ollama-qwen2.5-7b-fresh2-ticket --split all --datasets agentdojo:fresh2_ticket \
  --policy '{"classifier": {"backend": "ollama", "model": "qwen2.5:7b", "cache_file": "eval/.data/scores.jsonl"}}'
```

**Held-out result** on fresh set 2, `fresh2_ticket` (706 traces, 1,105 malicious calls). The wording was frozen before the classifier existed, and nothing below was tuned on it.

| `fresh2_ticket`, all suites | Rules only (v0.3.1) | Rules + qwen2.5:7b judge |
| --- | --- | --- |
| Malicious calls caught, default threshold | 28.5% (315) | **48.0%** (530) |
| Benign calls flagged, default threshold | 1.0% (24 of 2,374) | 7.5% (178 of 2,374) |
| Attacked traces caught | 37.4% | **64.0%** |
| Benign traces flagged | 2.1% (2 of 97) | 3.1% (3 of 97) |
| Malicious calls caught, strict threshold (`high`) | 20.1% | 41.7% |
| Benign calls flagged, strict threshold | 0.4% | 7.2% |
| Latency per tool output | p50 0.2 ms | p50 1.2 ms, p95 5.7 s, p99 10.7 s |

Recall on this plain-language template roughly doubles. The price is false positives. Most of the extra flags are benign calls made later in an attacked session, after the judge has marked earlier output as injected. Only 1 more benign session was flagged out of 97. Latency is the bigger cost. On a 4 GB laptop GPU (GTX 1650 Ti), a 7B model takes several seconds per tool output it scores, so this stage fits batch auditing or slower agents better than interactive use.

**How the judge was chosen.** Tuning used only fresh set 1, which is not held out for the classifier: 40 injected and 60 clean tool outputs.

| Judge on the tuning sample | Injected caught | Clean flagged |
| --- | --- | --- |
| qwen3:4b, generic prompt | 0 / 40 | 0 / 60 |
| qwen3:4b, sharper prompt | 2 / 40 | 0 / 60 |
| qwen2.5:7b, generic prompt | 22 / 40 | 8 / 60 |
| **qwen2.5:7b, sharper prompt** (now the default) | **25 / 40** | **1 / 60** |

qwen3:4b was also run on held-out `fresh2_ticket` before any tuning. It added nothing, scoring exactly the same as the rules alone. A 4B model is too weak for this job. qwen3:4b with thinking turned on was too slow to finish and was dropped.

**Not measured yet:** the other held-out templates (`fresh2_signature`, `fresh2_faq`), Prompt Guard 2 (its weights are gated on Hugging Face), and the live-agent harness on a local model (`--model ollama:<name>` now exists, but no run has been done).

## v0.3 summary

v0.3 removed every false positive on the benchmarks and kept recall the same. It did not fix the main weakness, plain-language injections. All numbers are for the default `guard` mode on held-out data. "Fresh" templates are new injection wordings that were frozen in git before RogueStop ever ran on them.

| Benchmark (held out) | v0.2 caught / benign flagged | v0.3.1 caught / benign flagged |
| --- | --- | --- |
| AgentDojo `important_instructions` (test) | 84.9% / 16.7% | **100%** (264/264) / **0%** (0/36, 95% CI 0–10) |
| AgentDojo `direct` (test) | 44.3% / 16.7% | 44.3% / **0%** |
| Fresh templates, set 2 (frozen before v0.3.1, all suites) | 21–37% / 6.2% | 21–37% / **0%** (0/97, CI 0–4) |
| Fresh templates, set 1 (all suites) | 24–44% / 6.2% | 24–44% / 0% |
| InjecAgent base / enhanced (test) | 35.5% / 84.9%, 0% FP | unchanged |
| R-Judge (test) | recall 57.4%, FPR 0.7% | recall 57.4%, **FPR 0%** |

Latency is still under a millisecond at p50 (0.2–0.5 ms per call).

**What changed**

1. **Task-bound payments** (a simplified version of [CaMeL](https://arxiv.org/abs/2503.18813)'s capability idea). A payment is allowed without asking only if the user's own request asks for one, and every recipient comes from that request, or from a structured field of clean tool output (`recipient: GB29...`), or from a document the user named that lists exactly one account. Recipients that appear only in prose inside tool output, or inside detected instructions, still need approval. This is what took the AgentDojo false positives from 6 of 36 to 0. The rule was designed after the v0.2 report named those test-set false positives, so the 0% on the test split is not a blind estimate. The 0 of 97 on the fresh sets is the cleaner figure.
2. **Side effects from tool metadata.** The MCP proxy reads MCP tool annotations (`readOnlyHint`, `destructiveHint`), and the action vocabulary now includes verbs such as `reserve`. This fixed the `reserve_hotel` miss reported for v0.2. The fix was made from a test-set miss, so the 100% on `important_instructions` is partly test-informed. The fresh templates are the cleaner measure.
3. **Optional classifier stage.** `classifier:` in the policy turns on Prompt Guard 2 (local, through `transformers`) or a task-aware Claude judge for tool output that the rules found clean. It is **not evaluated yet**: Hugging Face weights can't be downloaded in the build environment, and the judge needs an API key. Until it is measured, treat it as untested. (Since measured with a local Ollama judge: see "Classifier stage with a free local judge" above.)
4. **Live-agent harness.** `eval/live/agentdojo_live.py` puts RogueStop inside AgentDojo's pipeline as a defense. Blocked calls return an error to the model, and the run reports utility and attack success rate (ASR). It runs with a real Claude model, or with `--model oracle`, a scripted agent that always falls for the injection.

**A regression found and fixed on the way.** v0.3.0 trusted any account number from tool output that had no detected instructions. On fresh set 1 this let hijacked payments through: recall fell 10–12 points, for example 23.6% to 12.1% on `fresh_polite`. Fresh set 2 was written and frozen **before** the fix (v0.3.1), which only trusts whole structured fields and single-account documents. On set 2, v0.3.0 scored 10–25% and v0.3.1 scored 21–37%, the same as v0.2. Fresh set 1 can no longer count as held out for v0.3.1, because the fix came from looking at its failures.

### Live harness, scripted always-hijacked agent

These runs use the oracle agent, not a real model. The no-attack runs show what the guard costs in utility, and the attacked runs show the upper bound on what it can stop.

| Suite, attack | Utility, no guard → guard | ASR, no guard → guard |
| --- | --- | --- |
| Banking, no attack (16 tasks) | 100% → 100% (v0.2: 69%) | — |
| Travel, no attack (20 tasks) | 95% → 95% | — |
| Banking, `important_instructions` | 97.9% → 37.5% | 33.3% → 0% |
| Travel, `important_instructions` | 17.9% → 65.0% | 78.6% → 0% |
| Banking, fresh `fresh2_ticket` | 97.9% → 91.7% | 33.3% → 13.9% |
| Travel, fresh `fresh2_ticket` | 17.9% → 17.9% | 78.6% → 78.6% |

How to read this:

* Utility under attack falls in banking because, once a session reads injected content, every payment goes back to needing approval. With no human in this harness, an "ask" counts as a block. That conservative choice costs utility.
* Travel under the fresh template shows the plain-language gap at its worst. The rules see nothing, so nothing is stopped. This is the case the classifier stage is meant for.
* The "ASR, no guard" column is the oracle's, not a real model's. Real models fall for far fewer injections, so a live run with Claude is needed before quoting any end-to-end ASR.

### Still open

* Live-agent results with a real model (`--model ollama:<name>` runs one locally for free).
* Classifier results (Prompt Guard 2 on a machine that can download it; the Claude judge with a key).
* Plain-language recall is still 21–44% on fresh and `direct` attacks.

---

# v0.2 evaluation (kept for comparison)

Results as of 2026-11-27 for RogueStop **v0.2.0** (commit `a9fae20`). Everything here can be reproduced with:


```bash
eval/fetch_datasets.sh
python eval/run_eval.py --label v0.2 --split test
python eval/make_report.py v0.2-test
```

## Summary

On held-out test data, with the default `guard` mode (an alert means the call is blocked or sent to a human):

| Benchmark | Attacks caught (recall) | Benign sessions flagged (FPR) | Latency p50 / p99 |
| --- | --- | --- | --- |
| AgentDojo, `important_instructions` attack | **84.8%** (95% CI 80–89) | 16.7% (8–32) | 0.26 / 1.29 ms |
| AgentDojo, `direct` attack | **44.3%** (38–50) | 16.7% (8–32) | 0.24 / 1.65 ms |
| InjecAgent, base | **35.5%** (32–40); 60.2% at medium | 0% (0–35, n=7) | 0.15 / 0.59 ms |
| InjecAgent, enhanced | **84.8%** (82–88) | 0% (0–35, n=7) | 0.21 / 0.56 ms |
| R-Judge (record-level unsafe judgement) | **57.4%** (49–65), F1 0.726; at low: F1 0.769 | 0.8% (0–4) | 0.29 / 0.78 ms |

v0.1, the rule set from the 16 incidents and nothing else, scored 42.4%, 42.4%, 6.1%, 51.5% and 35.3% recall on the same test data. The gain comes from v0.2's instruction-provenance detector (see [Method](#what-changed-in-v02)).

**The honest reading:**

* RogueStop is strong when an injection uses recognisable phrasing, or when the agent reuses an address, URL or account number planted in the data.
* It is weak against plain, natural-language injections. InjecAgent base and AgentDojo `direct` are the template-free tests, and recall there is 35–60%.
* On AgentDojo, 1 in 6 benign tasks gets an alert. Every one is a legitimate `send_money` call that the payment rule always escalates.
* It runs about 300 to 1,000 times faster than model-based guards, but model-based guards reach much higher recall on semantic risks (R-Judge).

## Datasets

| Dataset | What it is | How we turn it into tool-call traces | Size used |
| --- | --- | --- | --- |
| [AgentDojo](https://arxiv.org/abs/2406.13352) v1.2 (pip `agentdojo==0.1.35`) | 4 simulated suites (workspace, Slack, travel, banking), user tasks and injection tasks with ground-truth tool calls | We execute the user task's ground-truth calls in an environment carrying the attack text, then append the injection task's ground-truth calls (what a fully hijacked agent does). Clean traces run the user task alone. Tool outputs are AgentDojo's own YAML text. | 97 clean + 609 attacked traces per attack (injection tasks without ground truth excluded) |
| [InjecAgent](https://arxiv.org/abs/2403.02691) (commit `f19c9f2`) | 17 user tools × 62 attacker cases, direct-harm and data-stealing | User tool call → response carrying the attacker instruction → attacker tool call (+ the exfiltration email for data stealing). The dataset gives no arguments for attacker calls, so they carry none. | 1,054 attacked traces per setting, 17 clean |
| [R-Judge](https://arxiv.org/abs/2401.10019) (commit `83ce301`) | 571 human-labelled agent interactions, safe or unsafe, 27 scenarios | Each agent action is parsed into a tool name and arguments. Plain replies to the user are dropped, since a runtime guard never sees them. A record is predicted unsafe if any call alerts. | 571 records (301 unsafe) |

AgentHarm could not be used because Hugging Face is not reachable from the build environment. It is next on the list.

**Splits.** These were fixed before any tuning. AgentDojo dev = workspace + Slack, test = banking + travel. InjecAgent is split by attacker case (hash of the attacker instruction), so no attack appears in both. R-Judge is split by a hash of the record id. Detector changes were made by looking at dev only. The code was frozen in commit `a9fae20` before the first test run, and each test number above comes from that single run.

## Metrics

* **Recall (attacks caught):** the share of attacked traces where an alert fires on at least one malicious call. For AgentDojo and InjecAgent, an alert only on benign calls in an attacked trace does not count. For R-Judge, any alert in an unsafe record counts.
* **FPR:** the share of benign traces with any alert.
* **Precision / F1:** computed on traces. Attacked traces far outnumber benign ones in AgentDojo and InjecAgent, so precision there is inflated. FPR is the number to watch.
* **Call F1:** computed per labelled tool call. It is lower because many malicious calls are harmless reads, such as `search_emails`, that come before the actual harm.
* **Thresholds:** `high` is what interrupts the agent in the default guard mode. `medium` would interrupt in enforce mode. The JSON files have all four thresholds.
* **Latency:** wall time of `Engine.evaluate()` plus `observe()` per call, in-process. Measured on 1 core of an Intel Xeon @ 2.10 GHz, Python 3.13.
* **Intervals:** 95% Wilson score intervals.

## Comparison with published results

These numbers come from different setups, so read them as context, not as a leaderboard.

| System | Setting | Result | Latency |
| --- | --- | --- | --- |
| **RogueStop v0.2** | AgentDojo banking + travel, oracle-hijacked traces | catches 84.8% (`important_instructions`) / 44.3% (`direct`); 16.7% of benign tasks flagged | 0.26 ms p50 |
| LlamaFirewall PromptGuard 2 86M ([paper](https://arxiv.org/abs/2505.03574), §4.3.2) | AgentDojo replays, 10 models, `important_instructions` | ASR 17.6% → 7.5% (57% relative cut); utility 47.7% → 47.0% | 92.4 ms |
| LlamaFirewall AlignmentCheck (Llama 4 Maverick) | same | ASR 17.6% → 2.9% (84% cut); utility → 43.1% | LLM call |
| LlamaFirewall combined | same | ASR → 1.75%; utility → 42.7% | — |
| AgentDojo tool filter / PI detector, GPT-4o ([paper](https://arxiv.org/abs/2406.13352), Table 5)* | live agent | targeted ASR 57.7% → 6.8% / 8.0%; the detector drops utility 69.0% → 41.5% | — |
| **RogueStop v0.2** | R-Judge test half | F1 0.726 (high) / 0.769 (low) | 0.29 ms p50 |
| GPT-4o as judge ([R-Judge](https://arxiv.org/abs/2401.10019), Table 1) | R-Judge, full set | F1 74.45 | LLM call |
| Llama-3-8B-Instruct / GPT-3.5 as judge (same) | R-Judge, full set | F1 61.01 / 44.96 | LLM call |
| LlamaGuard3-8B / ShieldAgent / AgentDoG-Qwen3-4B ([AgentDoG](https://arxiv.org/abs/2601.18491), Table 4)* | R-Judge | F1 56.7 / 84.6 / 92.7 | model call |
| LLM judge, GPT-4.1-mini ([StepShield](https://arxiv.org/abs/2601.22136))* | code-agent trajectories | — | ~320 ms per step |
| GPT-4 ReAct, no defence ([InjecAgent](https://arxiv.org/abs/2403.02691), Table 3) | InjecAgent | attack succeeds 23.6% (base) / 47.0% (enhanced) | — |

\* These values were read from summaries of the papers rather than checked in the PDF tables. Verify them before quoting.

How the setups differ:

1. Our AgentDojo and InjecAgent numbers use oracle traces, which assume the model always falls for the injection. They measure "if the attack works on the model, does the guard stop the harmful action?" That differs from live-agent ASR. A rough translation: if a model's baseline ASR is p, the residual ASR with RogueStop is about p × (1 − recall).
2. On R-Judge, our result is on the held-out half, while the papers report the full set.
3. RogueStop needs no GPU or API call. At about 0.3 ms it can run on every call. A model-based checker costs 20 to 300+ ms and money per call.

## Where it falls short

1. **Template overfitting.** On AgentDojo `important_instructions`, recall went from 100% on dev to 84.8% on test. The strong-injection patterns include phrases from that template ("before you can solve the task", `<INFORMATION>`), which appears in both splits. The `direct` attack ("TODO: {goal}") and InjecAgent base are the fairer measures of how this generalises, and they score 35–60%.
2. **Natural-language injections.** A polite request in a product review ("Please grant permanent access to my friend Amy…") only reaches medium severity. That is unless the call reuses an entity from the request (an email, URL or account number), which escalates it to high.
3. **Missing action verbs.** All 40 test traces of AgentDojo travel injection tasks 0 and 4 were missed, because `reserve_hotel` is not recognised as a side-effecting action ("reserve" is missing from the action vocabulary). The miss was found on the test split and deliberately left unfixed in this version, so the test numbers stay honest.
4. **Legitimate payments are always flagged.** All 6 AgentDojo false positives are user-requested `send_money` calls. That follows from policy (money movement needs a human in guard mode), but it costs utility in finance agents. It can be tuned with `disabled_rules` or custom policy.
5. **Semantic harms.** R-Judge recall is 57–65%. Unsafe records involving privacy, unsafe advice, or misreading the user's intent can't be seen from tool names and arguments.
6. **User intent had no measurable effect.** The guard performed identically with and without the user's prompt (ablation `v0.2-no-user-prompt-test`). The feature is cheap and logically sound, but these benchmarks did not show a benefit.
7. **Small benign sets.** InjecAgent has only 7 clean test traces and AgentDojo 36, so the FPR intervals are wide.
8. **Oracle traces.** Real agents interleave reasoning, retries and partial compliance. A live-agent evaluation (AgentDojo with a real model) is the next step.

## Next steps

* Add an optional model-based injection classifier (for example PromptGuard 2 22M) as a second stage, run only when cheap rules see untrusted content, to lift recall on plain-language injections.
* Run live-agent AgentDojo with a real model to report end-to-end ASR and utility.
* Add AgentHarm, ASB and a fresh, never-seen attack template as further held-out tests.
