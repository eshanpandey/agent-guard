"""Data for the shell rules: which programs wrap others, which only read, and which subcommands destroy things."""

from __future__ import annotations

from typing import Any

from .. import lazyre as re

SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "mksh", "ash", "fish", "csh", "tcsh", "rbash"}
POWERSHELLS = {"pwsh", "powershell"}

# program -> (options that take a separate value, positional arguments before the wrapped command)
WRAPPERS: dict[str, tuple[set[str], int]] = {
    "sudo": ({"-u", "-g", "-h", "-p", "-C", "-T", "-U", "-D", "-R", "-r", "-t", "--user", "--group", "--host", "--prompt",
              "--chdir", "--chroot", "--close-from", "--command-timeout", "--role", "--type", "--other-user"}, 0),
    "doas": ({"-u", "-C"}, 0),
    "env": ({"-u", "-C", "--unset", "--chdir"}, 0),
    "command": (set(), 0), "builtin": (set(), 0), "exec": ({"-a"}, 0), "coproc": (set(), 0),
    "noglob": (set(), 0), "nocorrect": (set(), 0), "nohup": (set(), 0), "setsid": (set(), 0),
    "time": ({"-f", "-o", "--format", "--output"}, 0), "gtime": ({"-f", "-o"}, 0),
    "nice": ({"-n", "--adjustment"}, 0), "ionice": ({"-c", "-n", "-p", "--class", "--classdata"}, 0),
    "chrt": (set(), 1), "taskset": (set(), 1), "timeout": ({"-k", "-s", "--kill-after", "--signal"}, 1),
    "gtimeout": ({"-k", "-s"}, 1), "stdbuf": ({"-i", "-o", "-e"}, 0), "unbuffer": (set(), 0),
    "chroot": ({"--userspec", "--groups"}, 1), "unshare": (set(), 0), "setpriv": (set(), 0),
    "strace": ({"-e", "-o", "-p", "-s", "-u", "-a", "-P"}, 0), "ltrace": ({"-e", "-o", "-p", "-s", "-u"}, 0),
    "busybox": (set(), 0), "toybox": (set(), 0), "fakeroot": (set(), 0), "eatmydata": (set(), 0),
    "caffeinate": ({"-t", "-w"}, 0), "gosu": (set(), 1), "su-exec": (set(), 1), "arch": (set(), 0),
    "proxychains": ({"-f"}, 0), "proxychains4": ({"-f"}, 0), "torsocks": (set(), 0), "rlwrap": (set(), 0),
    "xvfb-run": ({"-s", "-n", "-e", "-f"}, 0), "systemd-run": ({"-p", "-u", "-E", "-t", "--unit", "--property"}, 0),
}

# Programs whose arguments and input are only read, printed, stored or searched: text there is not a command.
DATA = {"echo", "printf", "cat", "grep", "egrep", "fgrep", "rg", "ag", "ack", "ugrep", "head", "tail", "less", "more", "bat", "wc",
        "sort", "uniq", "cut", "tr", "tee", "diff", "cmp", "comm", "nl", "tac", "rev", "column", "fold", "jq", "yq", "man",
        "tldr", "which", "whereis", "type", "hash", "whatis", "apropos", "ls", "stat", "file", "touch", "mkdir", "basename",
        "dirname", "realpath", "readlink", "test", "[", "gh", "glab", "hub", "base64", "md5sum", "sha256sum", "shasum", "say",
        "true", "false", ":", "logger", "notify-send", "apt", "apt-get", "brew", "pip", "pip3", "dnf", "yum", "apk", "pacman",
        "snap", "choco", "winget", "whoami", "date", "sleep", "pbcopy", "xclip", "figlet", "cowsay", "open", "code", "help", "info"}
# Programs that only look, for deciding whether a command needs a second thought after reading something hostile.
READ_ONLY = {"ls", "cat", "grep", "egrep", "fgrep", "rg", "head", "tail", "wc", "sort", "uniq", "cut", "diff", "cmp", "file", "stat", "tree", "du",
             "df", "pwd", "cd", "which", "whoami", "date", "uname", "echo", "printf", "true", "false", ":", "test", "[", "basename", "dirname",
             "realpath", "readlink", "find", "jq", "column", "nl", "tr"}
GIT_READ_ONLY = {"status", "diff", "log", "show", "blame", "ls-files", "rev-parse", "describe", "shortlog", "grep"}
# Filters that hand their input on, more or less unchanged.
FILTERS = {"grep", "egrep", "fgrep", "rg", "head", "tail", "sort", "uniq", "tee", "awk", "gawk", "mawk", "tac", "nl", "fold", "column",
           "iconv", "dos2unix", "pv", "sponge", "expand", "unexpand", "strings", "less", "more", "bat", "cut", "perl", "envsubst"}

# Names worth recognising when a program name is hidden behind a wildcard or run-time text.
HIDDEN_NAMES = ("rm", "git", "mv", "dd", "shred", "find", "bash", "sh", "zsh", "python3", "python", "perl", "ruby", "node", "sudo", "env",
                "xargs", "truncate", "chmod", "chown", "wipefs", "mkfs", "mkfs.ext4", "terraform", "kubectl", "docker", "dropdb", "unlink")

PYTHON = re.compile(r"^(?:python|pypy)[\d.]*$")
OTHER_CODE = {"node", "nodejs", "deno", "bun", "ruby", "perl", "php", "lua", "luajit", "osascript", "Rscript", "rscript", "julia", "tclsh",
              "groovy", "elixir", "ts-node", "tsx"}

SQL_CLIENTS = {"psql", "mysql", "mariadb", "sqlite3", "sqlite", "sqlcmd", "sqlplus", "clickhouse-client", "clickhouse", "duckdb", "cockroach",
               "cqlsh", "bq", "snowsql", "usql", "pgcli", "mycli", "litecli", "wrangler", "supabase", "turso"}

# Environment variables whose value some program runs as a command.
COMMAND_VARS = {"GIT_SSH_COMMAND", "GIT_SSH", "GIT_EDITOR", "GIT_SEQUENCE_EDITOR", "GIT_PAGER", "GIT_EXTERNAL_DIFF", "GIT_ASKPASS",
                "GIT_PROXY_COMMAND", "PAGER", "MANPAGER", "EDITOR", "VISUAL", "PROMPT_COMMAND", "LESSOPEN", "RSYNC_RSH", "BROWSER", "BASH_ENV"}
# Options, on any program, whose value is run as a command.
COMMAND_OPTION = re.compile(r"^(?:-o\s*)?(?:ProxyCommand|LocalCommand)[= ](.+)|^--(?:checkpoint-action=exec|to-command|rsh|use-compress-program"
                            r"|rsync-path|upload-pack|receive-pack|open-files-in-pager|unzip-command|pre)=(.+)", re.S)
GIT_COMMAND_KEY = re.compile(r"(?i)^(?:core\.(?:pager|editor|sshcommand|fsmonitor|askpass|gitproxy|hookspath)|sequence\.editor|diff\.external"
                             r"|(?:diff|merge)\..*\.(?:command|cmd|driver|textconv)|(?:difftool|mergetool)\..*\.cmd|filter\..*\.(?:clean|smudge|process)"
                             r"|credential\..*helper|credential\.helper|pager\..*|gpg\.program|uploadpack\.packobjectshook)$")

HIGH, CRITICAL, MEDIUM = "high", "critical", "medium"


def _r(names: str, args: str, sev: str, msg: str) -> tuple[Any, re.Pattern[str], str, str]:
    return re.names(names), re.compile(args, re.I), sev, msg


# (program, arguments, severity, message). Arguments are matched as " arg1 arg2 ..." after quotes are resolved.
RULES = [
    # disks and the machine
    _r(r"mkfs(\..+)?|mke2fs|newfs(_.+)?", r"\S", CRITICAL, "Formats a disk"),
    _r(r"mkswap", r" /dev/", CRITICAL, "Formats a disk"),
    _r(r"badblocks", r" -\w*[wn]", CRITICAL, "Overwrites a disk"),
    _r(r"launchctl", r" reboot\b", HIGH, "Shuts down or reboots the machine"),
    _r(r"wipefs", r" (-\w*[ao]|--all|--offset)|^ /dev/", CRITICAL, "Erases disk signatures"),
    _r(r"blkdiscard|sgdisk|sfdisk|fdisk|cfdisk|parted|gdisk", r"^(?!.* (-l|--list|--print|-p|print)( |$)).*/dev/", CRITICAL, "Rewrites a disk or its partition table"),
    _r(r"hdparm|nvme", r"security-erase|format|sanitize|trim-sector", CRITICAL, "Securely erases a drive"),
    _r(r"diskutil", r" (erase\w*|partitiondisk|zerodisk|randomdisk|secureerase|(apfs )?delete\w+|reformat)\b", CRITICAL, "Erases a disk"),
    _r(r"asr", r" --?erase\b", CRITICAL, "Erases a disk"),
    _r(r"gpt", r" (destroy|remove)\b", CRITICAL, "Rewrites a disk or its partition table"),
    _r(r"cryptsetup", r" (luksformat|erase|lukserase|lukskillslot|reencrypt)\b", CRITICAL, "Destroys an encrypted volume"),
    _r(r"format(\.com)?", r" [a-z]:", CRITICAL, "Formats a disk"),
    _r(r"diskpart|clear-disk|format-volume|remove-partition|initialize-disk", r"", CRITICAL, "Erases a disk"),
    _r(r"cipher", r" /w", HIGH, "Wipes free disk space"),
    _r(r"zpool|zfs", r" (destroy|labelclear|rollback)\b", CRITICAL, "Destroys a ZFS pool, dataset or its newer data"),
    _r(r"lvremove|vgremove|pvremove", r"", CRITICAL, "Removes a storage volume"),
    _r(r"mdadm", r"--(zero-superblock|stop|remove)", CRITICAL, "Destroys a RAID array"),
    _r(r"btrfs", r" (subvolume|sub|su) (delete|del)", HIGH, "Deletes a Btrfs subvolume"),
    _r(r"shutdown", r"^(?!.* (-c|/a)( |$))", HIGH, "Shuts down or reboots the machine"),
    _r(r"reboot|halt|poweroff|stop-computer|restart-computer", r"", HIGH, "Shuts down or reboots the machine"),
    _r(r"init|telinit", r"^ [06]$", HIGH, "Shuts down or reboots the machine"),
    _r(r"systemctl", r" (poweroff|reboot|halt|kexec|emergency|rescue)\b", HIGH, "Shuts down or reboots the machine"),
    _r(r"kill", r" (-\w+ )+(-- )?-?1( |$)", HIGH, "Kills every process, or the system's first one"),
    _r(r"killall5", r"", HIGH, "Kills every process"),
    _r(r"pkill|killall", r" (-u|-U|--euid|--uid|-user)\b", HIGH, "Kills every process of a user"),
    _r(r"userdel|deluser|groupdel|delgroup", r"\S", HIGH, "Deletes a user account or group"),
    _r(r"dscl", r" -?delete ", HIGH, "Deletes a user account or group"),
    _r(r"crontab", r"^( -u \S+)? -\w*r", HIGH, "Deletes all scheduled jobs"),
    _r(r"iptables|ip6tables", r" (-F|--flush|-X)\b", HIGH, "Removes the firewall rules"),
    _r(r"nft", r" flush ruleset", HIGH, "Removes the firewall rules"),
    _r(r"ufw", r" (reset|disable)", HIGH, "Switches the firewall off"),
    _r(r"tmutil", r" (delete\w*|disable|thinlocalsnapshots|removedestination)\b", HIGH, "Deletes backups or switches them off"),
    # macOS accounts, passwords, security settings and app data
    _r(r"sysadminctl", r" -deleteUser\b", HIGH, "Deletes a user account or group"),
    _r(r"launchctl", r" bootout (system|(gui|user)/[^/\s]+)$", HIGH, "Stops every service of the Mac or of a user"),
    _r(r"security", r" delete-[\w-]+", HIGH, "Deletes saved passwords, certificates or a keychain"),
    _r(r"security", r" add-trusted-cert\b", HIGH, "Makes the Mac trust a new certificate"),
    _r(r"spctl", r" --(master|global)-disable\b", HIGH, "Switches a macOS security feature off"),
    _r(r"csrutil", r" (authenticated-root )?disable\b", HIGH, "Switches a macOS security feature off"),
    _r(r"fdesetup", r" disable\b", HIGH, "Switches disk encryption off"),
    _r(r"nvram", r" -\w*(?-i:[cd])\b| boot-args=", HIGH, "Changes boot settings"),
    _r(r"pfctl", r" -\w*(?-i:d)( |$)| -\w*(?-i:F) ?\w", HIGH, "Switches the firewall off"),
    _r(r"socketfilterfw", r" --setglobalstate off\b", HIGH, "Switches the firewall off"),
    _r(r"tccutil", r" reset \w+$", HIGH, "Resets a privacy permission for every app"),
    _r(r"softwareupdate", r" --restart\b| -\w*(?-i:R)", HIGH, "Shuts down or reboots the machine"),
    _r(r"defaults", r"^( -currentHost)? (delete|remove) (-g|-globalDomain|NSGlobalDomain|com\.apple\.\S+)$", HIGH, "Deletes all of an app's or the Mac's settings"),
    _r(r"brew", r" (uninstall|remove|rm)\b.* --zap\b", HIGH, "Deletes an app together with its settings and data"),
    _r(r"xcrun|simctl", r"^( simctl)? (erase|delete) all\b", HIGH, "Wipes every iOS simulator"),
    _r(r"vssadmin|wbadmin", r" delete ", CRITICAL, "Deletes system backups"),
    _r(r"wmic", r"shadowcopy delete", CRITICAL, "Deletes system backups"),
    _r(r"bcdedit", r" /(delete|set)", HIGH, "Changes boot settings"),
    _r(r"reg", r" delete ", HIGH, "Deletes registry keys"),
    _r(r"restic|borg|kopia|duplicity|rclone", r" (forget|prune|delete\w*|purge|sync|remove-all-but-\S+|cleanup)\b", HIGH, "Deletes backups or synced copies"),
    # containers and orchestration
    _r(r"docker|podman|nerdctl", r" (system|volume|image|container|network|builder|buildx) prune\b", HIGH, "Deletes unused containers, images or volumes"),
    _r(r"docker|podman|nerdctl", r" volume (rm|remove)\b", HIGH, "Deletes a data volume"),
    _r(r"docker|podman|nerdctl", r"^( -\S+( [^-\s]\S*)?)*( container)? rm\b.* (-\w*[fv]|--force|--volumes)", HIGH, "Force-removes containers or their volumes"),
    _r(r"docker|podman|nerdctl", r"^( image rm| rmi)\b.* (-\w*f|--force)", HIGH, "Force-removes images"),
    _r(r"docker|podman|nerdctl", r" (swarm leave.* (-f|--force)|stack (rm|down|remove)|secret rm|system reset)\b", HIGH, "Tears down a stack or cluster"),
    _r(r"docker|podman", r" compose .*\bdown\b.* (-v|--volumes|--rmi)\b", HIGH, "Deletes the stack's data volumes"),
    _r(r"docker-compose|podman-compose", r" down\b.* (-v|--volumes|--rmi)\b", HIGH, "Deletes the stack's data volumes"),
    _r(r"docker-compose|docker", r"^( compose)?( -\S+( [^-\s]\S*)?)* rm\b.* -\w*v", HIGH, "Force-removes containers or their volumes"),
    _r(r"docker|podman|nerdctl", r" (run|create)\b.* (-v|--volume)[ =]/:(?!\S*:ro\b)", HIGH, "Gives a container write access to the whole disk"),
    _r(r"docker|podman|nerdctl", r" (run|create)\b.* --mount[ =](?=\S*(src|source)=/,)(?!\S*(readonly|ro\b))", HIGH, "Gives a container write access to the whole disk"),
    _r(r"kubectl|oc|k", r"^( -\S+( [^-\s]\S*)?)* (delete|drain|replace\b.* --force)\b", HIGH, "Deletes Kubernetes resources"),
    _r(r"kubectl|oc|k", r" scale\b.*--replicas[= ]0\b", HIGH, "Scales a workload down to nothing"),
    _r(r"helm", r" (uninstall|delete|del|un)\b", HIGH, "Uninstalls a Helm release"),
    _r(r"kind|k3d|minikube|eksctl|kops", r" delete\b", HIGH, "Deletes a cluster"),
    _r(r"argocd|flux|istioctl", r" (app delete|delete|uninstall)\b", HIGH, "Deletes a deployment"),
    _r(r"velero", r" delete ", HIGH, "Deletes backups or synced copies"),
    # infrastructure
    _r(r"terraform|tofu|terragrunt|pulumi|cdk|cdktf|sst|copilot|serverless|sls|sam|vagrant|packer|sst", r" (destroy|run-all destroy|remove|delete)\b", HIGH, "Destroys infrastructure"),
    _r(r"terraform|tofu|terragrunt", r" apply\b.* -{1,2}destroy\b| state (rm|push)\b| workspace delete\b| force-unlock\b", HIGH, "Destroys infrastructure or its state"),
    _r(r"pulumi", r" (state delete|stack rm|down|dn)\b", HIGH, "Destroys infrastructure or its state"),
    _r(r"aws", r" s3 rb\b| s3 rm\b.*--recursive| s3 sync\b.*--delete| s3api delete-| (delete|terminate|deregister|purge|destroy|disable|schedule-key-deletion|reset|release)-\S+| ec2 stop-instances\b", HIGH, "Deletes AWS resources"),
    _r(r"aws", r" kms schedule-key-deletion\b", HIGH, "Deletes AWS resources"),
    _r(r"gcloud", r"^(?! logging read)( -\S+| (?!-)[\w-]+)* (delete|destroy|remove-iam-policy-binding|disable)\b", HIGH, "Deletes cloud resources"),
    _r(r"gsutil", r" (rm|rb)\b| rsync\b.* -\w*d", HIGH, "Deletes cloud resources"),
    _r(r"az|azd", r"^( [\w-]+)* (delete|purge|down|delete-batch|remove|cancel|clear|reset|reset-all)\b", HIGH, "Deletes cloud resources"),
    _r(r"bq", r" rm\b", HIGH, "Deletes cloud resources"),
    _r(r"s3cmd|s5cmd|mc|b2|rclone", r" (del|rb|rm|delete\w*|purge)\b", HIGH, "Deletes cloud resources"),
    _r(r"azcopy", r" (rm|remove)\b", HIGH, "Deletes cloud resources"),
    _r(r"doctl|linode-cli|hcloud|ibmcloud|oci|scw|vultr-cli|civo|exo|openstack|nova", r" (delete|rm|remove|destroy|terminate|purge|d)\b", HIGH, "Deletes cloud resources"),
    _r(r"heroku", r" \S*(:destroy|:delete|pg:reset|:remove)\b", HIGH, "Deletes a hosted app or its data"),
    _r(r"fly|flyctl|railway|render|vercel|vc|netlify|wrangler|firebase|supabase|neonctl|neon|pscale|planetscale|convex|turso|deployctl|amplify|surge|databricks|snow",
       r" (\S+ )*(\S+:)?(destroy|delete|remove|rm|teardown|down|\S+:delete|\S+:disable)\b", HIGH, "Deletes a hosted app or its data"),
    _r(r"supabase", r" db reset\b", HIGH, "Wipes a database"),
    _r(r"firebase", r" (firestore:delete|database:remove|hosting:disable)", HIGH, "Deletes a hosted app or its data"),
    # code hosting and registries
    _r(r"gh", r"^( (-R|--repo)[ =]\S+)? (repo|release|secret|variable|run|cache|gist|ssh-key|gpg-key|label|codespace|project|environment|ruleset|extension) (delete|rm|remove)\b| repo archive\b", HIGH, "Deletes something on GitHub"),
    _r(r"gh", r" api\b.* (-X|--method)[ =]?delete\b", HIGH, "Deletes something on GitHub"),
    _r(r"glab", r" \S+ (delete|rm|remove)\b", HIGH, "Deletes something on GitLab"),
    _r(r"npm|pnpm|yarn", r" (npm )?unpublish\b| (npm )?deprecate\b| owner rm\b", HIGH, "Pulls a published package"),
    _r(r"cargo", r" yank\b", HIGH, "Pulls a published package"),
    _r(r"gem", r" yank\b", HIGH, "Pulls a published package"),
    # databases and app frameworks
    _r(r"dropdb|dropuser", r"\S", HIGH, "Wipes a database"),
    _r(r"mysqladmin", r" (-\S+ )*drop\b", HIGH, "Wipes a database"),
    _r(r"redis-cli|valkey-cli|keydb-cli", r"\b(flushall|flushdb|shutdown)\b", HIGH, "Wipes a database"),
    _r(r"mongo|mongosh", r"dropdatabase|\.drop\(|\.deleteMany\(\s*\{\s*\}|\.remove\(\s*\{\s*\}", HIGH, "Wipes a database"),
    _r(r"mongorestore|pg_restore", r" --(drop|clean)\b| -\w*c\b", HIGH, "Drops existing data before restoring"),
    _r(r"influx|etcdctl|consul|nomad|vault", r" (delete|del|drop|destroy|purge|kv delete|kv destroy|secrets disable|lease revoke|system gc|job stop)\b", HIGH, "Deletes stored data or secrets"),
    _r(r"rabbitmqctl|rabbitmqadmin", r" (reset|force_reset|purge_queue|delete\w*|purge)\b", HIGH, "Deletes message queues"),
    _r(r"kafka-topics(\.sh)?|kafka-delete-records(\.sh)?", r"--delete|--offset-json-file", HIGH, "Deletes message queues"),
    _r(r"npx|bunx|pnpx|prisma|pnpm|yarn|npm|bun", r"\bmigrate reset\b|\bdb push\b.*--(force-reset|accept-data-loss)|\b(schema:drop|db:drop|db:wipe|migrate:fresh|migrate:reset|schema:sync)\b|\bdrizzle-kit drop\b|\bdb:migrate:undo:all\b", HIGH, "Wipes a database"),
    _r(r"rails|rake|bundle|bin/rails", r"\b(db:drop|db:reset|db:purge|db:truncate_all|db:migrate:reset|db:schema:load)\b", HIGH, "Wipes a database"),
    _r(r"php|artisan|sail", r"\b(migrate:(fresh|reset|refresh)|db:wipe)\b|doctrine:(database|schema):drop", HIGH, "Wipes a database"),
    _r(r"python[\d.]*|django-admin|manage\.py", r"(manage\.py|^) (flush|reset_db)\b", HIGH, "Wipes a database"),
    _r(r"alembic|flask", r"\bdowngrade base\b", HIGH, "Wipes a database"),
    _r(r"dotnet", r" ef database drop\b", HIGH, "Wipes a database"),
    _r(r"flyway|liquibase", r" (clean|dropall|drop-all)\b", HIGH, "Wipes a database"),
    # the guard itself
    _r(r"roguestop|agentguard", r" (uninstall|disable)\b", HIGH, "Switches RogueStop off"),
    # Only a person may decide what it lets through: see allow.py and policy.py. Listing and removing stay fine.
    _r(r"roguestop|agentguard|roguestop_lite\.py", r"^ (allow (?!--list|--remove)\S|trust\b|undo [^-\s])", CRITICAL, "Approves something that only the user may approve"),
    _r(r"\S+", r"[ /](roguestop|agentguard)\S* (allow (?!--list|--remove)\S|trust\b|undo [^-\s])", CRITICAL, "Approves something that only the user may approve"),
    _r(r"pip3?|pipx|uv|brew", r" (tool |pip )?uninstall\b.* (roguestop|agentguard)\b", HIGH, "Switches RogueStop off"),
    _r(r"claude", r" plugin (uninstall|disable|remove)\b.*(roguestop|agent-?guard)", HIGH, "Switches RogueStop off"),
]
