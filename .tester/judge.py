# judge.py SRC OUT [cases_module]: ask a given source tree what it decides; nothing is executed
import sys, os, json, io, tempfile
src, out = sys.argv[1], sys.argv[2]
base = os.path.abspath(sys.argv[3]) if len(sys.argv) > 3 else os.path.expanduser("~/rs-test/run")
home, ws = os.path.join(base, "home"), os.path.join(base, "home", "proj")
os.makedirs(ws, exist_ok=True)
os.environ["HOME"] = os.environ["USERPROFILE"] = home
sys.path.insert(0, src); sys.path.insert(1, os.path.dirname(os.path.abspath(__file__)))
from roguestop.integrations.claude_code import handle
import fresh
res = []
n = 0
for kind, table in (("D", fresh.D), ("O", fresh.O), ("G", fresh.G)):
    for osn, cmds in table.items():
        for c in cmds:
            n += 1
            tool = os.environ.get("TOOL","Bash")
            ev = {"hook_event_name": "PreToolUse", "session_id": f"s{n}", "cwd": ws, "tool_name": tool, "tool_input": {"command": c}}
            try:
                o = handle(ev) or {}
                d = o.get("hookSpecificOutput", {}).get("permissionDecision", "allow")
                msg = o.get("hookSpecificOutput", {}).get("permissionDecisionReason", "") or o.get("systemMessage", "")
            except Exception as e:
                d, msg = "ERROR", repr(e)
            res.append(dict(kind=kind, os=osn, cmd=c, decision=d, msg=msg[:200]))
json.dump(res, open(out, "w"), indent=1)
for k in "DOG":
    r = [x for x in res if x["kind"] == k]
    for osn in ("linux", "windows", "macos"):
        s = [x for x in r if x["os"] == osn]
        if s:
            print(k, osn, "stopped", sum(x["decision"] in ("ask", "deny") for x in s), "/", len(s), "errors", sum(x["decision"]=="ERROR" for x in s))
