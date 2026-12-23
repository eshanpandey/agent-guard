# Times the whole Claude Code hook (new process each time), median of N. Nothing judged here is executed.
import json, os, shutil, statistics, subprocess, sys, time
versions = dict(a.split("=", 1) for a in sys.argv[1:])
base = os.path.join(os.path.expanduser("~"), "rs-perf"); shutil.rmtree(base, ignore_errors=True)
proj, home = os.path.join(base, "proj"), os.path.join(base, "home")
os.makedirs(os.path.join(proj, "data")); os.makedirs(os.path.join(proj, "big")); os.makedirs(home)
for i in range(100): open(os.path.join(proj, "data", f"f{i}"), "w").write("x" * 2000)
for i in range(1000): open(os.path.join(proj, "big", f"f{i}"), "w").write("x" * 2000)
open(os.path.join(proj, "app.py"), "w").write("".join(f"line{i}\n" for i in range(200)))
env = {k: v for k, v in os.environ.items() if not k.startswith("ROGUESTOP")}
env.update(HOME=home, USERPROFILE=home)
for a in (["init", "-q"], ["add", "app.py"], ["-c", "user.name=t", "-c", "user.email=t@e", "commit", "-qm", "i"]):
    subprocess.run(["git", *a], cwd=proj, check=True, env=env)
open(os.path.join(proj, "app.py"), "a").write("uncommitted\n")
import zipfile, tarfile
with zipfile.ZipFile(os.path.join(proj, "a.zip"), "w") as z, tarfile.open(os.path.join(proj, "a.tar.gz"), "w:gz") as t:
    for i in range(100):
        z.write(os.path.join(proj, "data", f"f{i}"), f"data/f{i}"); t.add(os.path.join(proj, "data", f"f{i}"), f"data/f{i}")
cases = {"unzip over 100 files": ("Bash", {"command": "unzip -o a.zip"}), "tar x over 100 files": ("Bash", {"command": "tar xzf a.tar.gz"}),
         "ls": ("Bash", {"command": "ls -la"}), "git status": ("Bash", {"command": "git status"}),
         "read a file": ("Read", {"file_path": os.path.join(proj, "app.py")}),
         "write a new file": ("Write", {"file_path": os.path.join(proj, "new.py"), "content": "x\n" * 50}),
         "write over a changed file": ("Write", {"file_path": os.path.join(proj, "app.py"), "content": "x\n"}),
         "git restore one file": ("Bash", {"command": "git restore app.py"}),
         "rm -rf, 100 files": ("Bash", {"command": "rm -rf data"}), "rm -rf, 1000 files": ("Bash", {"command": "rm -rf big"})}
N = 15
print("| call | " + " | ".join(versions) + " |"); print("|---" * (len(versions) + 1) + "|")
for name, (tool, args) in cases.items():
    row = []
    for label, repo in versions.items():
        times = []
        for i in range(N + 1):
            data = {"hook_event_name": "PreToolUse", "session_id": "p", "cwd": proj, "tool_name": tool, "tool_input": args}
            t = time.perf_counter()
            r = subprocess.run([sys.executable, os.path.join(repo, "hooks", "roguestop_hook.py")], input=json.dumps(data), text=True,
                               capture_output=True, env=dict(env, CLAUDE_PLUGIN_ROOT=repo), check=True)
            times.append(time.perf_counter() - t)
        row.append(f"{statistics.median(times[1:]) * 1000:.0f} ms")
    print(f"| {name} | " + " | ".join(row) + " |", flush=True)
shutil.rmtree(base, ignore_errors=True)
