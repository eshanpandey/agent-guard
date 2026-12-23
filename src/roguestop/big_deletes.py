"""Does this tool call delete something that matters?

For MCP and other tools that are not a shell, a file write or SQL, all there is to go on is the tool's
name, its annotations and its arguments. A whole database, repository, bucket or account, or many records
at once, is worth a question. One comment, label or row is not.
"""

from __future__ import annotations

from . import lazyre as re
from .models import ToolCall

MANY_IDS = 10
# Claude Code's own tools for its own to-do lists and schedules.
_AGENTS_OWN = {"delete", "teamdelete", "crondelete", "taskdelete"}
_VERBS = {"delete", "remove", "drop", "destroy", "purge", "wipe", "truncate", "erase", "terminate", "nuke", "teardown",
          "deprovision", "decommission"}
_ALWAYS_BULK = {"purge", "wipe", "truncate", "nuke"}
# A tool that starts this way looks at deletions, stops them or undoes them.
_NOT_DOING = {"list", "get", "search", "find", "describe", "show", "read", "check", "count", "preview", "view", "explain",
              "estimate", "validate", "cancel", "restore", "undo", "undelete", "recover", "prevent", "protect", "enable",
              "disable", "can", "is", "has"}
_PREPOSITIONS = {"from", "in", "of", "for", "on", "by", "with", "at", "to"}
_TRAILING = {"id", "ids", "permanently", "forever", "tool", "action", "v1", "v2", "request"}
_BIG = {"database", "db", "schema", "table", "column", "collection", "repository", "repo", "bucket", "project", "cluster",
        "namespace", "volume", "organization", "organisation", "org", "account", "workspace", "tenant", "server", "instance",
        "vm", "droplet", "environment", "index", "dataset", "keyspace", "warehouse", "stack", "app", "application", "service",
        "site", "domain", "zone", "disk", "drive", "backup", "snapshot", "user", "team", "guild", "channel", "vault",
        "queue", "topic", "resourcegroup", "machine"}
# Deleting every one of these loses little that can't be put back.
_SMALL = {"label", "tag", "reaction", "comment", "cache", "filter", "assignee", "reviewer", "watcher", "star", "cookie",
          "selection", "highlight", "annotation", "draft", "notification", "alias", "log", "lock", "session"}
# Plural of one of these, with no particular one picked out, means "whatever matches".
_DATA = {"record", "row", "document", "item", "entry", "message", "email", "event", "contact", "customer", "order",
         "file", "object", "point", "vector", "node", "page", "issue", "task", "data"}
_BULK_WORDS = {"all", "many", "bulk", "batch", "every", "multiple", "mass", "where"}
_GENERIC = {"", "resource", "entity", "thing", "object", "item"}
_TYPE_KEYS = ("type", "kind", "resource_type", "resourceType", "resource", "entity", "entity_type", "object_type", "target_type")
_FILTER_KEYS = ("filter", "filters", "where", "query", "condition", "criteria", "selector", "match", "prefix")
_EVERYTHING = {"", "*", "%", "{}", "[]", "1=1", "true", "all", "/"}
_ID_KEY = re.compile(r"(?i)(^|_)(id|ids|key|keys|uuid|number|name|sha|path|url|slug)$|[a-z](Id|Ids|Key|Keys|Name|Number)$")


def _words(name: str) -> list[str]:
    name = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", name)
    name = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1 \2", name)
    return [w for w in re.split(r"[^A-Za-z0-9]+", name.lower()) if w]


def _one(word: str) -> str:
    """The singular, for the words this module knows."""
    for plural, single in (("ies", "y"), ("ses", "s"), ("xes", "x"), ("s", "")):
        if word.endswith(plural):
            guess = word[: -len(plural)] + single
            if guess in _BIG or guess in _SMALL or guess in _DATA or guess in ("branch", "resource"):
                return guess
    if word in ("indices",):
        return "index"
    if word in ("branches",):
        return "branch"
    return word


def _object(words: list[str]) -> tuple[list[str], bool]:
    """What the verb applies to (`delete_label_from_repository` is about a label), and whether it followed the verb."""
    at = next(i for i, w in enumerate(words) if w in _VERBS)
    after = words[at + 1:]
    for i, w in enumerate(after):
        if w in _PREPOSITIONS:
            after = after[:i]
            break
    what = after or words[:at]         # `bucket_delete`, or `kubectl_delete` with the kind in the arguments
    while what and what[-1] in _TRAILING:
        what = what[:-1]
    if what[-2:] in (["resource", "group"], ["resource", "groups"]):
        what = what[:-2] + ["resourcegroup"]
    return what, bool(after)


def big_delete(call: ToolCall) -> str:
    """What the call would delete, if that is worth asking about; otherwise an empty string."""
    name = call.tool.rsplit("__", 1)[-1]
    if call.tool.lower() in _AGENTS_OWN:
        return ""
    hints = (call.meta or {}).get("annotations") or call.meta or {}
    if hints.get("readOnlyHint") is True or hints.get("destructiveHint") is False:
        return ""
    args = call.args
    if any(args.get(k) is True or str(args.get(k)).lower() == "true" for k in ("dry_run", "dryRun", "dryrun", "preview")):
        return ""

    words = _words(name)
    if not any(w in _VERBS for w in words):
        action = next((str(args[k]).lower() for k in ("action", "operation", "op", "method") if isinstance(args.get(k), str)), "")
        if not (action and _words(action) and _words(action)[0] in _VERBS):
            if "reset" in words and set(map(_one, words)) & {"database", "db", "project", "branch", "environment"}:
                return "a whole database, project or branch"
            return ""
        words = _words(action)         # `manage_resource(action=delete)`: the tool's own name says nothing
    verb_at = next(i for i, w in enumerate(words) if w in _VERBS)
    if set(words[:verb_at]) & _NOT_DOING:
        return ""

    what, after_verb = _object(words)
    head = _one(what[-1]) if what else ""
    plural = bool(what) and head != what[-1]
    bulk = bool(set(words) & _BULK_WORDS) or words[verb_at] in _ALWAYS_BULK

    # A generic tool says what it deletes in its arguments.
    typed = ""
    for key in _TYPE_KEYS:
        if isinstance(args.get(key), str) and len(args[key]) < 60:
            kinds = _words(args[key])
            typed = next((_one(k) for k in reversed(kinds) if _one(k) in _BIG), "")
            if typed:
                break
    if typed and (head in _GENERIC or not after_verb and head not in _BIG):
        return f"a whole {typed}"
    if head in _SMALL:
        return ""
    if head == "branch":
        branch = next((str(args[k]) for k in ("branch", "branch_name", "branchName", "ref", "name") if isinstance(args.get(k), str)), "")
        return f"the {branch} branch" if re.search(r"(?i)^(?:refs/heads/)?(main|master|prod|production|release)$", branch) else ""
    if head in _BIG:
        return f"{'several' if plural or bulk else 'a whole'} {head}{'s' if plural or bulk else ''}"

    noun = head if head and head not in _BULK_WORDS else "record"
    for key, value in args.items():
        if isinstance(value, (list, tuple)) and len(value) >= MANY_IDS:
            return f"{len(value)} items at once"
        if key.lower() in ("recursive", "cascade") and (value is True or str(value).lower() == "true"):
            return f"a {noun} and everything under it"
    filters = [args[k] for k in _FILTER_KEYS if k in args]
    if any(v in (None, {}, []) or str(v).strip().lower() in _EVERYTHING for v in filters):
        return f"every {noun} there is (the filter matches everything)"
    listed = any(isinstance(v, (list, tuple)) and v for v in args.values())
    if bulk and not listed:
        return f"many {noun}s at once"
    if plural and head in _DATA and not listed and (filters or not any(_ID_KEY.search(k) for k in args)):
        return f"every {noun} that matches"
    return ""
