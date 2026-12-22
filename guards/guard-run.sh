#!/bin/bash
# guard-run.sh: run one guard and record what it decided.
#
#   settings.json hook command:  bash <plugin>/guards/guard-run.sh <plugin>/guards/<guard>.sh [--hook-timeout N]
#
# N is the hook's own "timeout" in the same file, in seconds, so the wrapper knows how long it has and
# decides before Claude Code stops waiting. Without it the wrapper assumes 10.
#
# A guard reports a block by exit 2 and a reason on stderr. Claude reads that reason and
# nothing keeps it, so without this wrapper nobody can answer "has this guard blocked
# something it should not have?" or "has it quietly stopped working?".
#
# The wrapper is invisible: stdin, stdout, stderr and the exit code pass through unchanged.
#
# Verdicts:
#   allow   exit 0
#   block   exit 2, or exit 0 with a JSON permissionDecision "deny" on stdout
#   break   any other exit code. Claude Code treats that as non-blocking, so the guard
#           protected nothing. Treat a break as an incident.
#   absent  the guard is missing or damaged (see the integrity gate below)
#
# Logs (see CONTRACT.md): a daily activity-YYYY-MM-DD.tsv with one fixed-shape row per
# non-allow verdict, ledger.jsonl with the reason and a redacted, shortened subject, and a daily
# calls-YYYY-MM-DD.jsonl with one row for every call, allowed or not: outcome, timings, ids and
# version, never the command. An allowed call's row is written after the wrapper has exited.
#
# One addition: the plain-spelling second pass. When a guard allows a Bash command as written
# and the command has a shape a disguise needs, lib/unmask.py (next to guards/) re-spells it
# plainly and the same guard judges that too, so a disguise is blocked by the rule that blocks
# the plain command. It can add a block; it never removes one. The first run's result stands
# unless the second run blocks or asks. Nothing switches it off or points it elsewhere: the
# library is found only from this file's own location. A command with no such shape never
# starts the library, so an ordinary command pays for one pattern test and no process. When there
# is such a shape the library runs beside the guard's first run, so the two waits are not added up.

SECONDS=0                                  # count from here, whatever SECONDS the environment holds
unset GR_ERRN GR_PREFIX GR_VIA GR_JUDGED GR_AS GR_FINAL GR_CLEAN   # _record's per-call settings come from this file only
SL=skipped                                 # what the second look did, for the call row
GUARD="${1:-}"
[ $# -gt 0 ] && shift
# LIMIT: the second after which nothing more is started or waited for. It comes from the hook command only,
# never from the environment: a limit past the hook's timeout would let Claude Code stop waiting first.
HOOK_SECONDS=10
if [ "${1:-}" = "--hook-timeout" ]; then
  case "${2:-}" in ""|0*|*[!0-9]*|????*) ;; *) HOOK_SECONDS="$2" ;; esac
  shift
  [ $# -gt 0 ] && shift
fi
if [ "$HOOK_SECONDS" -ge 20 ]; then LIMIT=$((HOOK_SECONDS - 5)); else LIMIT=$((HOOK_SECONDS - 1)); fi

case "$GUARD" in "~/"*) GUARD="$HOME/${GUARD#\~/}" ;; esac
# The wrapper leaves the caller's directory below, so pin a relative guard path first.
case "$GUARD" in /*|"") ;; *) GUARD="$PWD/$GUARD" ;; esac
SELF="$0"
case "$SELF" in /*) ;; *) SELF="$PWD/$SELF" ;; esac
UNMASK="${SELF%/*}/../lib/unmask.py"

LOGDIR="${CLAUDE_SAFETY_LOG_DIR:-${CLAUDE_PLUGIN_DATA:-$HOME/.local/state/claude-safety}}"

# One private temp directory holds the payload, the guard's stdout and its stderr.
# mktemp with an explicit template behaves the same on macOS and Linux.
WORK="$(mktemp -d "${TMPDIR:-/tmp}/guard-run.XXXXXX" 2>/dev/null)" \
  || WORK="$(mktemp -d "/tmp/guard-run.XXXXXX" 2>/dev/null)" || WORK=""
LIB=""                                     # the library's process while it may still be running
GPID=""                                    # the guard's first run while it is running
KEEP=""                                    # 1 once a background row-writer owns $WORK and removes it
_clean_up() {
  [ -n "$LIB" ] && { kill -9 "$LIB"; wait "$LIB"; } 2>/dev/null
  [ -n "$KEEP" ] || rm -rf "$WORK"
}
[ -n "$WORK" ] && trap _clean_up EXIT
[ -n "$WORK" ] && : > "$WORK/m0"           # timing marks: a file's change time is read later, so no clock process runs now

# Write the log rows for a non-allow verdict. Given the hint "allow", first decide
# whether the exit-0 guard in fact denied through JSON on stdout.
#   _record <allow|block|break|absent> <rc>
# Optional, set by the caller for one call: GR_ERRN (which saved stderr is the reason),
# GR_PREFIX (text put before the reason), GR_VIA (a "via" field on the ledger row, which
# is left out otherwise), GR_JUDGED=1 (also write the "Judged as" line to $WORK/judged) and GR_AS (the
# name to record as the guard, when guard-run itself decided). GR_FINAL=1 marks the call's final verdict,
# which also writes the call row; GR_CLEAN=1 has the writer remove $WORK when it is done (it runs after exit).
_record() {
  mkdir -p "$LOGDIR" 2>/dev/null
  [ -n "$WORK" ] && [ "${GR_FINAL:-}" = 1 ] && [ ! -e "$WORK/m4" ] && : > "$WORK/m4"
  GR_GUARD="$GUARD" GR_HINT="$1" GR_RC="$2" GR_WORK="$WORK" GR_LOGDIR="$LOGDIR" GR_SELF="$SELF" GR_SL="$SL" \
  GR_ERRN="${GR_ERRN:-err}" GR_PREFIX="${GR_PREFIX:-}" GR_VIA="${GR_VIA:-}" GR_JUDGED="${GR_JUDGED:-}" GR_AS="${GR_AS:-}" \
  GR_FINAL="${GR_FINAL:-}" GR_CLEAN="${GR_CLEAN:-}" python3 -I -S - <<'PY' 2>/dev/null
import json, os, re, time

def _clean():
    if os.environ.get("GR_CLEAN") == "1" and os.environ.get("GR_WORK"):
        import shutil
        shutil.rmtree(os.environ["GR_WORK"], ignore_errors=True)

def write_call(verdict, reason, data):
    """One row per call in calls-YYYY-MM-DD.jsonl: outcome, timings, ids and version. Never the command."""
    if os.environ.get("GR_FINAL") != "1":
        return
    row = call_row(verdict, reason, data)
    try:
        logdir = os.environ.get("GR_LOGDIR") or "."
        with open(os.path.join(logdir, "calls-%s.jsonl" % row["ts"][:10]), "a", encoding="utf-8") as fh:
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")
    except OSError:
        pass

def call_row(verdict, reason, data):
    w = os.environ.get("GR_WORK") or ""
    def mark(name):
        try:
            return os.stat(os.path.join(w, name)).st_mtime_ns if w else None
        except OSError:
            return None
    m = [mark("m%d" % i) for i in range(5)]
    end = m[4] or time.time_ns()
    ms = {}
    if m[0]:
        if m[1]:
            ms["first"] = (m[1] - m[0]) // 1000000
            if m[2]:
                ms["library_wait"] = (m[2] - m[1]) // 1000000
                if m[3]:
                    ms["second"] = (m[3] - m[2]) // 1000000
        ms["total"] = (end - m[0]) // 1000000
    if verdict == "block" and "[TOO_COMPLEX]" in reason:
        outcome = "refuse-time"
    elif verdict == "absent" or (verdict == "block" and "[library-incomplete]" in reason):
        outcome = "refuse-integrity"
    elif verdict in ("stopped", "stood-down"):
        outcome = verdict
    else:
        outcome = verdict
    self_dir = os.path.dirname(os.environ.get("GR_SELF") or "")
    root = os.path.dirname(self_dir)
    copy = "managed" if os.path.exists(os.path.join(root, "managed-guard")) else "plugin"
    version = ""
    for path in (os.path.join(root, "VERSION"), os.path.join(root, ".claude-plugin", "plugin.json")):
        try:
            with open(path, encoding="utf-8") as fh:
                text = fh.read(65536)
            version = str(json.loads(text).get("version") or "") if path.endswith(".json") else text.strip()[:40]
            break
        except (OSError, ValueError, AttributeError):
            continue
    guard_sha = ""
    try:
        import hashlib
        with open(os.environ.get("GR_GUARD") or "", "rb") as fh:
            guard_sha = hashlib.sha256(fh.read()).hexdigest()[:12]
    except OSError:
        pass
    ti = data.get("tool_input") if isinstance(data.get("tool_input"), dict) else {}
    cmd = ti.get("command") if isinstance(ti.get("command"), str) else ""
    row = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
           "guard": os.path.basename(os.environ.get("GR_AS") or os.environ.get("GR_GUARD") or "?"),
           "outcome": outcome, "rc": int(os.environ.get("GR_RC") or 0),
           "event": str(data.get("hook_event_name") or ""), "tool": str(data.get("tool_name") or ""),
           "session_id": str(data.get("session_id") or ""), "tool_use_id": str(data.get("tool_use_id") or ""),
           "cwd": str(data.get("cwd") or ""),
           "unattended": "1" if os.environ.get("CLAUDE_SAFETY_UNATTENDED") == "1" else "0",
           "version": version, "copy": copy, "guard_sha": guard_sha,
           "second_look": os.environ.get("GR_SL") or "", "ms": ms,
           "override": cmd.lstrip().startswith("CLAUDE_GUARD_OVERRIDE=")}
    if os.environ.get("GR_VIA"):
        row["via"] = os.environ["GR_VIA"]
    if outcome not in ("allow", "stopped", "stood-down"):
        m = re.search(r"\[([A-Za-z_-]+)\]", reason)
        row["class"] = m.group(1) if m else ""
    return row

def payload():
    try:
        d = json.loads(read("in") or "{}")
    except ValueError:
        d = {}
    return d if isinstance(d, dict) else {}

work = os.environ.get("GR_WORK") or ""
def read(name):
    if not work:
        return ""
    try:
        with open(os.path.join(work, name), encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return ""

verdict = os.environ.get("GR_HINT", "break")
reason = read(os.environ.get("GR_ERRN") or "err").strip()

if verdict == "allow":
    # Exit 0 is a block when the guard denied through structured output instead.
    try:
        out = json.loads(read("out") or "{}")
    except ValueError:
        out = {}
    if isinstance(out, dict):
        hso = out.get("hookSpecificOutput") or {}
        if isinstance(hso, dict) and hso.get("permissionDecision") == "deny":
            verdict = "block"
            reason = str(hso.get("permissionDecisionReason") or reason)
        elif out.get("decision") == "block":
            verdict = "block"
            reason = str(out.get("reason") or reason)
if verdict == "ask":
    try:
        hso = json.loads(read("out") or "{}").get("hookSpecificOutput") or {}
        reason = str(hso.get("permissionDecisionReason") or reason)
    except (ValueError, AttributeError):
        pass
if verdict in ("allow", "stopped", "stood-down"):
    try:
        write_call(verdict, reason, payload())
    finally:
        _clean()
    raise SystemExit(0)

SECRET_PATTERNS = [
    # Authorization-style header values
    (r"(?i)\b(bearer|basic|token)\s+[A-Za-z0-9._~+/=-]{8,}", r"\1 ***"),
    # key=value and key: value where the key names a secret
    (r"(?i)(\b[\w.-]*(?:passw(?:or)?d|passwd|pwd|secret|token|api[_-]?key|apikey|access[_-]?key"
     r"|private[_-]?key|credential|authorization)[\w.-]*[\"']?\s*[=:]\s*)"
     r"(\"[^\"]*\"|'[^']*'|[^\s\"',;&|]+)", r"\1***"),
    # a secret-named flag followed by its value: --password hunter2
    (r"(?i)(\s--?(?:password|passwd|pass|token|secret|api-?key)\s+)(\"[^\"]*\"|'[^']*'|\S+)", r"\1***"),
    # user:password given to -u / --user (curl and friends)
    (r"(?:^|(?<=\s))((?:-u|--user)[=\s]+[\"']?[^:\s\"']+:)[^\s\"']+", r"\1***"),
    # credentials inside a URL
    (r"(?i)(\b[a-z][a-z0-9+.-]*://[^/\s:@]+:)[^@\s/]+@", r"\1***@"),
    # well-known token shapes
    (r"\b(?:sk|pk|rk)-[A-Za-z0-9_-]{16,}", "***"),
    (r"\b(?:gh[pousr]_|github_pat_)[A-Za-z0-9_]{20,}", "***"),
    (r"\bxox[abprs]-[A-Za-z0-9-]{10,}", "***"),
    (r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", "***"),
    (r"\bAIza[0-9A-Za-z_-]{30,}", "***"),
    (r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}", "***"),
    (r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)", "***"),
    # any long unbroken run of hex or base64 characters
    (r"\b[A-Fa-f0-9]{32,}\b", "***"),
    (r"[A-Za-z0-9+/_-]{40,}={0,2}", "***"),
]

def redact(text, limit):
    # Cut before the patterns run: some cost the cube of the text's length (`a.a.a.` x 8,000
    # took about 3 s), and this runs inside the hook's time limit, after a guard has blocked.
    # The margin past `limit` keeps a secret that starts inside the kept part matched.
    text = " ".join(str(text)[:limit * 8 + 4000].split())[:limit + 1000]
    for pat, rep in SECRET_PATTERNS:
        text = re.sub(pat, rep, text, flags=re.S)
    return text[:limit]

data = payload()
ti = data.get("tool_input") if isinstance(data.get("tool_input"), dict) else {}
subject = ti.get("command") or ti.get("file_path") or ti.get("url") or ti.get("path") or ""

if os.environ.get("GR_JUDGED") == "1":
    # The plain spelling the guard judged, shown to Claude as the first line of the refusal.
    try:
        plain = json.loads(read("in2") or "{}")["tool_input"]["command"]
    except (ValueError, KeyError, TypeError):
        plain = ""
    if plain:
        try:
            with open(os.path.join(work, "judged"), "w", encoding="utf-8") as fh:
                fh.write("Judged as (disguise removed): %s\n" % redact(plain, 300))
        except OSError:
            pass

ts = time.strftime("%Y-%m-%dT%H:%M:%S%z")
unattended = "1" if os.environ.get("CLAUDE_SAFETY_UNATTENDED") == "1" else "0"
guard = os.path.basename(os.environ.get("GR_AS") or os.environ.get("GR_GUARD") or "?")
logdir = os.environ.get("GR_LOGDIR") or "."
row = {
    "ts": ts,
    "guard": guard,
    "verdict": verdict,
    "rc": int(os.environ.get("GR_RC") or 0),
    "tool": str(data.get("tool_name") or ""),
    "cwd": str(data.get("cwd") or ""),
    "unattended": unattended,
    "subject": redact(subject, 120),
    "reason": redact(os.environ.get("GR_PREFIX", "") + reason, 400),
}
if os.environ.get("GR_VIA"):
    row["via"] = os.environ["GR_VIA"]
try:
    # The same call's outcome, ids and release as its row in calls-*.jsonl, so the two files join on tool_use_id.
    call = call_row(verdict, os.environ.get("GR_PREFIX", "") + reason, data)
    for k in ("outcome", "class", "session_id", "tool_use_id", "event", "version", "copy", "guard_sha", "ms"):
        if k in call:
            row[k] = call[k]
except Exception:
    pass
try:
    with open(os.path.join(logdir, "activity-%s.tsv" % ts[:10]), "a", encoding="utf-8") as fh:
        fh.write("\t".join([ts, guard, verdict, unattended]) + "\n")
    with open(os.path.join(logdir, "ledger.jsonl"), "a", encoding="utf-8") as fh:
        fh.write(json.dumps(row, ensure_ascii=False) + "\n")
except OSError:
    pass
try:
    write_call(verdict, os.environ.get("GR_PREFIX", "") + reason, data)
finally:
    _clean()
PY
}

# _record_later <verdict> <rc>: the final row of a call that was let through, written by a detached
# process after this one exits, so writing it never holds up the call. That process owns $WORK from here.
_record_later() {
  [ -n "$WORK" ] && : > "$WORK/m4"
  KEEP=1
  ( GR_FINAL=1 GR_CLEAN=1 _record "$1" "$2" ) < /dev/null > /dev/null 2>&1 &
}

# Stopped from outside (Claude Code's hook timeout sends a signal first): note it, then go.
_stopped() {
  [ -n "$GPID" ] && kill -9 "$GPID" 2>/dev/null
  _record_later stopped "$1"
  exit "$1"
}
_stop_traps() {
  [ -n "$WORK" ] && trap _clean_up EXIT
  trap '_stopped 143' TERM
  trap '_stopped 129' HUP
  trap '_stopped 130' INT
}
_stop_traps

# --- Plain-spelling second pass ----------------------------------------------------
# _may_hide <payload text>: succeed when the Bash or Monitor command in it may be written in a disguise the library
# can see through, fail when it is only plain words, so an ordinary command never starts the library. It
# can only err toward "maybe": anything it cannot read counts as a hit. The text work is bounded: nothing
# here replaces text inside the command (bash 3.2 does that in quadratic time: a comment of 8,000 quotes
# once took 9 s), a payload over 4,096 characters goes straight to the library, and a tool name that is
# not a plain literal goes to the library too. tests/test_precheck_sound.py holds the property that
# whatever the library rewrites is flagged here.
# Not flagged: only plain words, `&&`, `~`, `$NAME` alone, `--flag=value`. Flagged: any backslash in the
# command as the JSON spells it (so any quote, escaped newline, tab or \u escape), a single quote, any of
# { } [ ] ? ( ) | < > # ! ; * ` , a lone & (the library re-spells a backgrounded list as ( list ) &), a
# trailing && or ||, `$` followed by anything but a name, $IFS, an assignment word, and the words the
# library looks through (wrappers, shells, eval, coproc, trap, awk, sed, xargs, perl).
_may_hide() {
  local p="$1" re m head pre rest c name
  # Which tool: read from the keys before "tool_input" only (what comes after is the model's own text),
  # and only as a plain literal. Another tool is skipped; anything else is asked about.
  head="${p:0:2048}"
  pre="${head%%\"tool_input\"*}"
  re='"tool_name"[[:space:]]*:[[:space:]]*"([A-Za-z0-9_]*)"'
  [[ $pre =~ $re ]] || return 0
  name="${BASH_REMATCH[1]}"
  m="${BASH_REMATCH[0]}"
  rest="${pre#*"$m"}"
  case "$rest" in *'"tool_name"'*) return 0 ;; esac
  [ "$name" = Bash ] || [ "$name" = Monitor ] || return 1
  [ "${#p}" -gt 4096 ] && return 0
  re='"command"[[:space:]]*:[[:space:]]*"'
  [[ $p =~ $re ]] || return 0
  m="${BASH_REMATCH[0]}"
  rest="${p#*"$m"}"
  re='"command"[[:space:]]*:'
  [[ $rest =~ $re ]] && return 0                  # a second "command" key: do not guess which one counts
  c="${rest%%\"*}"                                # the string ends at the first quote; an escaped one leaves its backslash in c
  case "$c" in
    *'\'*|*'{'*|*'}'*|*'['*|*']'*|*'?'*|*'('*|*')'*|*'|'*|*'<'*|*'>'*|*'#'*|*'!'*|*';'*|*'*'*|*'`'*|*"'"*) return 0 ;;
  esac
  re='\$([^A-Za-z_]|$)'
  [[ $c =~ $re ]] && return 0
  re='\$IFS'
  [[ $c =~ $re ]] && return 0
  re='(^|[ &])[A-Za-z_][A-Za-z0-9_]*[+]?='
  [[ $c =~ $re ]] && return 0
  re='(^|[^&<>|])&([^&>]|$)'
  [[ $c =~ $re ]] && return 0
  re='&&[[:space:]]*$'
  [[ $c =~ $re ]] && return 0
  re='(^|[^A-Za-z0-9_.-])(sudo|doas|env|command|builtin|exec|nohup|nice|ionice|timeout|gtimeout|time|stdbuf|setsid|busybox|sh|bash|zsh|dash|ksh|eval|coproc|trap|awk|gawk|mawk|nawk|sed|xargs|[Pp][Ee][Rr][Ll][0-9.]*)($|[^A-Za-z0-9_.-])'
  [[ $c =~ $re ]] && return 0
  return 1
}

# _decision <file>: print deny, ask or none for the structured decision a guard printed.
_decision() {
  python3 -I -S - "$1" <<'PY' 2>/dev/null
import json, sys
try:
    with open(sys.argv[1], encoding="utf-8", errors="replace") as fh:
        out = json.loads(fh.read() or "{}")
except (OSError, ValueError):
    out = {}
word = "none"
if isinstance(out, dict):
    hso = out.get("hookSpecificOutput")
    pd = hso.get("permissionDecision") if isinstance(hso, dict) else None
    if pd == "deny" or out.get("decision") == "block":
        word = "deny"
    elif pd == "ask":
        word = "ask"
print(word)
PY
}

# _plain_ok <payload file> <library output file>: succeed when the library printed the same Bash or Monitor
# payload with only the command replaced by a different, non-empty string, and the payload is a
# before-the-tool call (a result coming back from a tool is not judged twice).
_plain_ok() {
  python3 -I -S - "$1" "$2" <<'PY' 2>/dev/null
import json, sys
try:
    # Both files are read the way the library reads its input: an undecodable byte becomes U+FFFD (strict
    # reading would reject a payload the library handled, and that disguised command would get no second look)
    with open(sys.argv[1], encoding="utf-8", errors="replace") as fh:
        a = json.loads(fh.read())
    with open(sys.argv[2], encoding="utf-8", errors="replace") as fh:
        b = json.loads(fh.read())
    ta, tb = a["tool_input"], b["tool_input"]
    ca, cb = ta["command"], tb["command"]
    ok = (a["tool_name"] in ("Bash", "Monitor") and b["tool_name"] == a["tool_name"]
          and "tool_response" not in a and a.get("hook_event_name") != "PostToolUse"
          and isinstance(ca, str) and isinstance(cb, str) and cb.strip() and cb != ca
          and dict(a, tool_input=dict(ta, command=cb)) == b)
except (RecursionError, MemoryError):
    sys.exit(3)         # too deep or too big to compare: the caller refuses
except Exception:
    ok = False
sys.exit(0 if ok else 1)
PY
}

# _run_limited <seconds> <stdin file> <stdout file> <stderr file> <command...>
# Runs the command with a wall-clock limit (there is no `timeout` on macOS and bash 3.2 has no
# fractional clock). Sets LIM_RC to its exit code and LIM_KILLED to 1 when the limit stopped it.
_run_limited() {
  local secs="$1" inf="$2" outf="$3" errf="$4" pid wd
  shift 4
  rm -f "$WORK/fired"
  "$@" < "$inf" > "$outf" 2> "$errf" &
  pid=$!
  _watchdog "$secs" "$pid"
  wd=$!
  wait "$pid" 2>/dev/null
  LIM_RC=$?
  kill "$wd" 2>/dev/null
  { wait "$wd"; } 2>/dev/null
  LIM_KILLED=0
  [ -e "$WORK/fired" ] && LIM_KILLED=1
  return 0
}

# _watchdog <seconds> <pid>: in the background, after that long, note it in $WORK/fired and kill the pid. Its own
# sleep goes when it is stopped with a plain kill, so no timer outlives the wrapper. The wrapper's traps are off
# while it starts: a new child can still hold them for a moment (seen on bash 5.3), and one told to stop in that moment
# ran _clean_up, which removed $WORK under the wrapper.
_watchdog() {
  trap - EXIT TERM HUP INT
  ( sp=""
    trap '[ -n "$sp" ] && kill "$sp"; exit 0' TERM
    sleep "$1" &
    sp=$!
    wait "$sp"
    : > "$WORK/fired"
    kill -9 "$2" ) < /dev/null > /dev/null 2>&1 &
  _stop_traps
}

# _folder_there: refuse the call when $WORK has gone. Every answer is read from files in it, and a missing file reads as
# "nothing to say", so going on without it would let a call through unjudged.
_folder_there() {
  [ -s "$WORK/in" ] && return 0
  echo "BLOCKED by guard-run [folder-gone]: this check's temporary folder was removed while it ran, so this call is" \
       "refused rather than waved through unchecked." >&2
  echo "DO THIS INSTEAD: run the same command again. If it keeps happening, tell the user that something is clearing" \
       "the temporary folder." >&2
  WORK="" GR_FINAL=1 GR_AS=guard-run.sh _record absent 2
  exit 2
}

# _start_library: ask the library for the plain spelling, in the background. Sets LIB.
_start_library() {
  python3 -I -S "$UNMASK" --payload "$WORK/in" < /dev/null > "$WORK/in2" 2> "$WORK/err2" &
  LIB=$!
}

# _finish_library <seconds>: wait at most that long for the library, then stop it. Sets LIM_RC to its exit
# code and LIM_KILLED to 1 when this stopped it. One that had already finished is never called late: its
# answer is whole. The watchdog is started only for one still running.
_finish_library() {
  local wd="" pid="$LIB"
  rm -f "$WORK/fired"
  if kill -0 "$pid" 2>/dev/null; then
    _watchdog "$1" "$pid"
    wd=$!
  fi
  { wait "$pid"; } 2>/dev/null
  LIM_RC=$?
  LIB=""
  if [ -n "$wd" ]; then
    kill "$wd" 2>/dev/null
    { wait "$wd"; } 2>/dev/null
  fi
  LIM_KILLED=0
  [ "$LIM_RC" -gt 128 ] && [ -e "$WORK/fired" ] && LIM_KILLED=1
  return 0
}

# _unmask_intact <file>: the same idea as _guard_intact. A library that exists but is empty or cut
# off (it ends on a "# guard-end" line) must not quietly switch the second look off; one that is
# missing altogether is a wrapper deployed without it and keeps today's behaviour.
_unmask_intact() {
  [ -s "$1" ] || return 1
  local tail_bytes last
  tail_bytes="$(tail -c 200 "$1" 2>/dev/null)"
  last="${tail_bytes##*$'\n'}"
  [ "$last" = "# guard-end" ]
}

# _refuse_in_time <what>: the refusal for a command whose plain spelling there was no time to judge.
_refuse_in_time() {
  local gn="${GUARD##*/}"
  gn="${gn%.sh}"
  : > "$WORK/out"
  printf '%s\n%s\n' \
    "BLOCKED by $gn [TOO_COMPLEX]: $1, so it cannot be checked within the hook's time limit and is refused rather than let through unchecked." \
    "DO THIS INSTEAD: split it into smaller commands (put long data in a file first and refer to the file), or ask the person to run it themselves." \
    > "$WORK/err"
  RC=2
  VIA=plain
  HINT=block
}

# _refuse_broken <what>: the refusal for a second look that broke. Nobody has looked for the disguise, so the first run's
# allow does not stand. The break itself is recorded by the caller.
_refuse_broken() {
  local gn="${GUARD##*/}"
  gn="${gn%.sh}"
  SL=broke
  : > "$WORK/out"
  printf '%s\n%s\n' \
    "BLOCKED by $gn [second-look-broke]: $1, so it is refused rather than let through unchecked." \
    "DO THIS INSTEAD: try the call once more. If plain commands are refused too, stop and tell the user: the guards' files need repair, and every call they judge is refused until then. In their own terminal, \`claude plugin uninstall safety@swarm-protect\` and then \`claude plugin install safety@swarm-protect\` puts the files back, \`claude plugin disable safety@swarm-protect\` works without them meanwhile, and for a managed copy managed/install.sh does both (--uninstall removes it)." \
    > "$WORK/err"
  RC=2
  VIA=plain
  HINT=block
}

# _second_pass: the first run allowed a Bash command that may be disguised. Take the plain spelling from
# the library, which was started beside the first run, and let the same guard judge it. Sets, when the
# plain pass decided, RC and the saved out/err to the second run's (or a refusal), VIA=plain, HINT (what
# _record is told) and JUDGE=1 when the refusal should open with the "Judged as" line. Otherwise leaves
# the first result alone. It is done by LIMIT: SECONDS counts whole seconds, so the time spent is taken
# as SECONDS+1 (never less than the truth), the library may run until 1 s before LIMIT (its own cap is 1 s
# of processor time, so a busy machine does not count against the command and a costly one still stops
# early) and so may the guard, which is told to judge for 1 s less than that (at most its own 5 s). With a
# library not finished by then, or no time left for the guard once a plain form exists, the command is
# refused: a slow check must not be a way past it.
_second_pass() {
  local e wu budget bv old oi d
  SL=refused
  if [ -z "$LIB" ]; then                        # it was not intact, so it was never started
    : > "$WORK/out"
    echo "BLOCKED by guard-run [library-incomplete]: the safety plugin's library '${UNMASK##*/}' is empty or" \
         "cut off, so this command cannot be checked for disguises and is refused rather than waved through." > "$WORK/err"
    echo "DO THIS INSTEAD: ask the user to reinstall the safety plugin (reinstalling restores the file)." >> "$WORK/err"
    RC=2
    VIA=plain
    HINT=block
    AS=guard-run.sh
    return 0
  fi
  e=$((SECONDS + 1))
  wu=$((LIMIT - 1 - e))
  [ "$wu" -lt 0 ] && wu=0
  _finish_library "$wu"
  _folder_there
  : > "$WORK/m2"
  if [ "$LIM_KILLED" = 1 ]; then
    _refuse_in_time "working out what it would run did not finish in the time available"
    return 0
  fi
  if [ "$LIM_RC" -gt 128 ]; then
    # Ended by a signal this did not send (the system short of memory, a stray kill): it never answered.
    _refuse_in_time "working out what it would run was stopped before it finished"
    return 0
  fi
  if [ "$LIM_RC" = 3 ]; then
    # Exit 3: the library stopped on its work budget, size limit or time cap. Nothing may get past the
    # second look by being expensive to read. (Exit 0 with no output is "nothing to see": unsure allows.)
    _refuse_in_time "working out what it would run took more work than the check allows"
    return 0
  fi
  if [ "$LIM_RC" != 0 ]; then
    # Any other exit is the library broken: put on record, and refused.
    GR_ERRN=err2 GR_PREFIX="the plain-spelling library broke: exit $LIM_RC; " _record break "$LIM_RC"
    _refuse_broken "working out what it would run ended in an error (exit $LIM_RC)"
    return 0
  fi
  SL=nothing
  [ -s "$WORK/in2" ] || return 0
  _plain_ok "$WORK/in" "$WORK/in2"
  case $? in
    0) ;;
    3) _refuse_in_time "the call is nested too deeply to check"
       return 0 ;;
    1) return 0 ;;                               # nothing to see: the same command, or not an answer to this call
    *) _refuse_broken "checking what it would run ended in an error"
       return 0 ;;
  esac
  SL=refused
  e=$((SECONDS + 1))
  budget=$((LIMIT - 2 - e))
  if [ "$budget" -lt 1 ]; then
    _refuse_in_time "judging what it would run needs more time than is left"
    return 0
  fi
  wu=$((budget + 1))
  [ "$budget" -gt 5 ] && budget=5
  # The guards read this and can only lower their own 5 s; keep a lower value already set.
  bv="$budget"
  old="${CLAUDE_SAFETY_BUDGET_SECONDS:-}"
  oi="${old%%.*}"
  if [[ $old =~ ^([0-9]+[.]?[0-9]*|[.][0-9]+)$ ]] && [[ $old =~ [1-9] ]] && [ "${oi:-0}" -lt "$budget" ]; then
    bv="$old"
  fi
  # The second run writes no rows of its own (a guard's override row is written once, by the first run).
  mkdir -p "$WORK/nolog" 2>/dev/null
  CLAUDE_SAFETY_LOG_DIR="$WORK/nolog" CLAUDE_PLUGIN_DATA="$WORK/nolog" CLAUDE_SAFETY_BUDGET_SECONDS="$bv" _run_limited "$wu" "$WORK/in2" "$WORK/out2" "$WORK/err2" "$GUARD" "$@"
  _folder_there
  : > "$WORK/m3"
  if [ "$LIM_KILLED" = 1 ]; then
    _refuse_in_time "judging what it would run did not finish in the time available"
    return 0
  fi
  SL=judged
  case "$LIM_RC" in
    0) d=none
       if [ -s "$WORK/out2" ]; then
         case "$(cat "$WORK/out2")" in
           *'"permissionDecision"'*|*'"decision"'*) d="$(_decision "$WORK/out2")"; d="${d:-deny}" ;;
         esac
       fi
       case "$d" in
         deny) HINT=allow ;;
         ask)  mv "$WORK/out2" "$WORK/out"; mv "$WORK/err2" "$WORK/err"
               RC=0; VIA=plain; JUDGE=1; HINT=ask
               return 0 ;;
         *)    return 0 ;;
       esac ;;
    2) HINT=block ;;
    *) GR_ERRN=err2 GR_PREFIX="the plain-spelling run broke: " _record break "$LIM_RC"
       _refuse_broken "this guard ended in an error on what the command would run (exit $LIM_RC)"
       return 0 ;;
  esac
  mv "$WORK/out2" "$WORK/out"
  mv "$WORK/err2" "$WORK/err"
  RC="$LIM_RC"
  VIA=plain
  JUDGE=1
}

# --- One copy runs --------------------------------------------------------------------
# The managed installer puts root-owned copies of the guards on this Mac, and Claude Code runs them for every
# call. When the managed copy of this guard is the same guard, run the same way, on the same settings, running
# this plugin copy as well only doubles the cost: a call needs both to allow it, and both would give the same
# answer. So the plugin copy stands down. The proof rests only on root-owned files the agent cannot write;
# anything missing, unreadable, different or not owned by root means this copy runs. Nothing in the environment
# can make it stand down that would not also make the managed copy judge the call the same way.
MANAGED_HOME="/Library/Application Support/ClaudeCode"
MANAGED_OWNER=0
MANAGED_PY="/Library/Developer/CommandLineTools/usr/bin/python3"

# _managed_runs_same: succeed only when the managed copy will judge this call exactly as this copy would.
_managed_runs_same() {
  [ -d "$MANAGED_HOME/claude-safety" ] && [ -x "$MANAGED_PY" ] || return 1
  case "$SELF" in "$MANAGED_HOME"/*) return 1 ;; esac          # this is the managed copy
  GR_MH="$MANAGED_HOME" GR_MO="$MANAGED_OWNER" GR_GUARD="$GUARD" GR_SELF="$SELF" GR_UNMASK="$UNMASK" GR_IN="$WORK/in" \
  "$MANAGED_PY" -I -S - <<'PY' 2>/dev/null
import json, os, re, stat, sys
E = os.environ
home, owner = E["GR_MH"], int(E["GR_MO"])
root = os.path.join(home, "claude-safety")

def owned(path, parents=False):
    """Owned by the managed owner, not a link, not writable by group or others."""
    st = os.lstat(path)
    if st.st_uid != owner or stat.S_ISLNK(st.st_mode) or st.st_mode & 0o022:
        return False
    if parents:
        d = os.path.dirname(path)
        while d and d != "/":
            pst = os.lstat(d)
            if pst.st_uid not in (0, owner) or stat.S_ISLNK(pst.st_mode) or pst.st_mode & 0o022:
                return False
            d = os.path.dirname(d)
    return True

def same(a, b):
    with open(a, "rb") as fa, open(b, "rb") as fb:
        return fa.read() == fb.read()

def merged(path):
    cfg = {}
    if path:
        with open(path, encoding="utf-8") as fh:
            user = json.load(fh)
        if not isinstance(user, dict):
            raise ValueError("config is not an object")
        cfg = user
    return cfg

try:
    with open(E["GR_IN"], encoding="utf-8", errors="replace") as fh:
        data = json.load(fh)
    event, tool, name = data["hook_event_name"], data["tool_name"], os.path.basename(E["GR_GUARD"])
    if not (isinstance(event, str) and isinstance(tool, str) and event and tool):
        sys.exit(1)
    # 1. The managed copy's files: root-owned, and the same files as this copy's.
    pairs = [(E["GR_GUARD"], os.path.join(root, "guards", name)), (E["GR_SELF"], os.path.join(root, "guards", "guard-run.sh"))]
    here_lib = os.path.normpath(os.path.join(os.path.dirname(E["GR_SELF"]), "..", "lib"))
    for lib in ("unmask.py", "safety-config.py"):
        if os.path.exists(os.path.join(here_lib, lib)) or os.path.exists(os.path.join(root, "lib", lib)):
            pairs.append((os.path.join(here_lib, lib), os.path.join(root, "lib", lib)))
    launcher = os.path.join(root, "managed-guard")
    if not owned(launcher, parents=True):
        sys.exit(1)
    for mine, theirs in pairs:
        if not (owned(theirs) and owned(os.path.dirname(theirs)) and same(mine, theirs)):
            sys.exit(1)
    # 2. The settings: a root-owned managed settings file wires the managed launcher for this guard, on this event and tool,
    #    no managed file switches hooks off, and the session started after that file last changed (so it has loaded it).
    files = [os.path.join(home, "managed-settings.json")]
    dd = os.path.join(home, "managed-settings.d")
    if os.path.isdir(dd):
        files += sorted(os.path.join(dd, f) for f in os.listdir(dd) if f.endswith(".json"))
    wired = None
    for f in files:
        if not os.path.exists(f):
            continue
        if not owned(f, parents=True):
            sys.exit(1)
        with open(f, encoding="utf-8") as fh:
            d = json.load(fh)
        if not isinstance(d, dict) or d.get("disableAllHooks") is True:
            sys.exit(1)
        for group in (d.get("hooks") or {}).get(event) or []:
            m = group.get("matcher") or ""
            try:
                hit = m in ("", "*") or re.fullmatch(m, tool) is not None
            except re.error:
                hit = False
            for h in group.get("hooks") or [] if hit else []:
                if h.get("type") == "command" and h.get("command") == launcher and (h.get("args") or [None])[0] == name:
                    wired = f
    if not wired:
        sys.exit(1)
    tp = data.get("transcript_path")
    if not isinstance(tp, str) or not tp:
        sys.exit(1)
    born = os.stat(tp)
    born = getattr(born, "st_birthtime", born.st_mtime)
    if os.stat(wired).st_mtime >= born:
        sys.exit(1)
    # 3. The same settings, folders and environment as the managed launcher gives its copy.
    with open(launcher, encoding="utf-8") as fh:
        text = fh.read()
    m = re.search(r'\bHOME="([^"$`\\]*)"', text)
    if not m or os.path.realpath(m.group(1)) != os.path.realpath(os.path.expanduser("~")):
        sys.exit(1)
    if os.path.realpath(E.get("TMPDIR") or "/tmp") != os.path.realpath(os.confstr(65537)):   # DARWIN_USER_TEMP_DIR
        sys.exit(1)
    mine = None
    for c in (E.get("CLAUDE_SAFETY_CONFIG"),
              os.path.join(E["CLAUDE_PLUGIN_DATA"], "config.json") if E.get("CLAUDE_PLUGIN_DATA") else None,
              os.path.expanduser("~/.config/claude-safety/config.json")):
        if c and os.path.isfile(c):
            mine = c
            break
    theirs = os.path.join(root, "config.json")
    if not owned(theirs) or merged(mine) != merged(theirs):
        sys.exit(1)
except SystemExit:
    raise
except BaseException:
    sys.exit(1)
sys.exit(0)
PY
}

# --- Integrity gate ----------------------------------------------------------------
# A guard caught mid-write does not fail closed on its own: an empty file exits 0, and a
# file cut off at a line boundary may still parse and allow. Both look like a normal
# allow. So the wrapper refuses to run a guard that is missing, not executable, empty or
# does not end on a known final line. This is the one place the plugin fails closed: a
# guard unsure about a command allows it, but absent enforcement is refused.
# The check reads only the last 200 bytes, so it costs almost nothing per tool call.
_guard_intact() {
  [ -f "$1" ] && [ -s "$1" ] || return 1
  local tail_bytes last
  tail_bytes="$(tail -c 200 "$1" 2>/dev/null)"   # $( ) drops trailing newlines
  last="${tail_bytes##*$'\n'}"
  case "$last" in
    PY|EOF|fi|esac|done|"}"|exit|"exit "*|"# guard-end"|"sys.exit("*|"raise SystemExit"*) return 0 ;;
  esac
  return 1
}

if [ -z "$GUARD" ] || [ ! -x "$GUARD" ] || ! _guard_intact "$GUARD"; then
  echo "BLOCKED by guard-run [guard-absent]: the guard '${GUARD##*/}' is missing, not" \
       "executable, empty or truncated, so this tool call is refused rather than waved" \
       "through unchecked." >&2
  echo "DO THIS INSTEAD: ask the user to restore or reinstall the safety plugin's guard" \
       "file (reinstalling the plugin restores it). When editing a guard, write it to a" \
       "temp file and mv it into place so no reader sees a partial file. A guard that is" \
       "intact must end on a line such as 'exit 0', 'fi', 'PY' or '# guard-end'." >&2
  [ -n "$WORK" ] && cat > "$WORK/in" 2>/dev/null
  GR_FINAL=1 _record absent 2
  exit 2
fi

# Guards run python with -I -S, but pin the rest too: run from / so nothing in the
# session's directory can shadow a module, keep the project dir for guards that need it,
# and ignore the user site-packages.
export CLAUDE_PROJECT_DIR="${CLAUDE_PROJECT_DIR:-$PWD}"
export PYTHONNOUSERSITE=1
cd / 2>/dev/null || true

if [ -z "$WORK" ]; then
  # No temp space: run the guard straight through and log the verdict without detail.
  "$GUARD" "$@"
  RC=$?
  case "$RC" in 0) ;; 2) GR_FINAL=1 _record block 2 ;; *) GR_FINAL=1 _record break "$RC" ;; esac
  exit $RC
fi

cat > "$WORK/in"
# Claude Code always sends a payload. An empty one means something on the way here failed, such
# as a stand-in cat on PATH, and a guard handed nothing would allow it. So this is refused too.
if [ ! -s "$WORK/in" ]; then
  echo "BLOCKED by guard-run [no-payload]: the guard received no tool call to judge, so this call" \
       "is refused rather than waved through unchecked." >&2
  echo "DO THIS INSTEAD: ask the user to restart Claude Code. If it happens again, check that" \
       "nothing on PATH is standing in for cat." >&2
  GR_FINAL=1 _record absent 2
  exit 2
fi
# One copy runs: the managed copy judges this call the same way, so this one stands down.
if _managed_runs_same; then
  _record_later stood-down 0
  exit 0
fi
# A command that may be disguised has the library started now, beside the first run. Its answer is read
# only if that run allows; otherwise it is stopped on the way out.
MAY_HIDE=0
if [ -f "$UNMASK" ]; then
  PAYLOAD_TEXT=""
  IFS= read -r -d '' PAYLOAD_TEXT < "$WORK/in"
  if _may_hide "$PAYLOAD_TEXT"; then
    MAY_HIDE=1
    SL=not-needed
    _unmask_intact "$UNMASK" && _start_library
  fi
fi
# The braces keep bash's own notice of a background job that died (the library, killed from outside) off stderr.
# It runs in the background and is waited for, so a stop signal is handled at once (_stopped), not after it.
{ "$GUARD" "$@" < "$WORK/in" > "$WORK/out" 2> "$WORK/err" & GPID=$!; wait "$GPID"; RC=$?; } 2>/dev/null
GPID=""
[ "$RC" = 2 ] || _folder_there             # a block already given stands
: > "$WORK/m1"

# A plain allow of a Bash command that may be disguised gets the second pass before anything is
# printed, because a block there replaces this result.
VIA=""
JUDGE=""
HINT=""
AS=""
if [ "$RC" = 0 ] && [ "$MAY_HIDE" = 1 ]; then
  FIRST_ALLOWS=1
  if [ -s "$WORK/out" ]; then
    case "$(cat "$WORK/out")" in
      *'"permissionDecision"'*|*'"decision"'*) [ "$(_decision "$WORK/out")" = none ] || FIRST_ALLOWS=0 ;;
    esac
  fi
  [ "$FIRST_ALLOWS" = 1 ] && _second_pass "$@"
  [ "$RC" != 0 ] || _folder_there                # nothing is allowed on answers that may have been lost
fi

if [ -n "$VIA" ]; then
  # The plain pass decided: log it, then show its result with the plain spelling first.
  GR_FINAL=1 GR_VIA="$VIA" GR_JUDGED="$JUDGE" GR_AS="$AS" _record "${HINT:-block}" "$RC"
  [ -s "$WORK/out" ] && cat "$WORK/out"
  [ -s "$WORK/judged" ] && cat "$WORK/judged" >&2
  [ -s "$WORK/err" ] && cat "$WORK/err" >&2
  exit $RC
fi

[ -s "$WORK/out" ] && cat "$WORK/out"
[ -s "$WORK/err" ] && cat "$WORK/err" >&2

case "$RC" in
  0)
    # Only an exit-0 guard that printed a decision needs a closer look now; a plain allow's row comes later.
    DECIDED=""
    if [ -s "$WORK/out" ]; then
      case "$(cat "$WORK/out")" in
        *'"permissionDecision"'*|*'"decision"'*) DECIDED=1 ;;
      esac
    fi
    if [ -n "$DECIDED" ]; then GR_FINAL=1 _record allow 0; else _record_later allow 0; fi ;;
  2) GR_FINAL=1 _record block 2 ;;
  *) GR_FINAL=1 _record break "$RC" ;;
esac
exit $RC
