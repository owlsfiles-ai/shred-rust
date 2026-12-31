#!/usr/bin/env python3
"""Shared CLI/red-team tests for shred-rust and shred-blood.
Usage: cli_tests.py /path/to/binary [--gnu-differential]
All destructive operations happen inside fresh temp directories."""
import json, os, subprocess, sys, tempfile

BIN = os.path.abspath(sys.argv[1])
GNU = "--gnu-differential" in sys.argv
passed = failed = 0
failures = []

def check(name, cond, detail=""):
    global passed, failed
    if cond:
        passed += 1
    else:
        failed += 1
        failures.append(f"{name}: {detail}")

def run(args, cwd, binary=BIN, **kw):
    return subprocess.run([binary] + args, cwd=cwd, capture_output=True, timeout=30, **kw)

def mk(d, name, data=b"A" * 100):
    p = os.path.join(d, name)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "wb") as f:
        f.write(data)
    return p

def fresh():
    return tempfile.mkdtemp(prefix="shred-test-")

# --- basic overwrite semantics ---
d = fresh(); mk(d, "f", b"secret" * 10)
r = run(["-n", "1", "-z", "-x", "f"], d)
check("zero-exact", r.returncode == 0 and open(d + "/f", "rb").read() == b"\0" * 60, r.stderr)
d = fresh(); mk(d, "f", b"A" * 100)
r = run(["-n", "1", "-z", "f"], d)
check("block-rounding", r.returncode == 0 and os.path.getsize(d + "/f") == 4096, os.path.getsize(d + "/f"))
d = fresh(); mk(d, "f", b"B" * 1000)
r = run(["-n", "0", "-z", "-x", "-s", "10", "f"], d)
data = open(d + "/f", "rb").read()
check("size-smaller", r.returncode == 0 and data[:10] == b"\0" * 10 and data[10:] == b"B" * 990)
d = fresh(); mk(d, "f", b"B" * 100)
r = run(["-n", "0", "-z", "-x", "-s", "2K", "f"], d)
check("size-extends", r.returncode == 0 and os.path.getsize(d + "/f") == 2048)
for suffix, expect in [("1KB", 1000), ("1KiB", 1024), ("1k", 1024), ("1b", 512), ("1B", 1024), ("1M", 1048576)]:
    d = fresh(); mk(d, "f", b"B" * 10)
    r = run(["-n", "0", "-z", "-x", "-s", suffix, "f"], d)
    check(f"suffix-{suffix}", r.returncode == 0 and os.path.getsize(d + "/f") == expect, r.stderr)
d = fresh(); mk(d, "f")
r = run(["-n", "0", "f"], d)
check("n0-noop", r.returncode == 0 and open(d + "/f", "rb").read() == b"A" * 100)
d = fresh(); mk(d, "f", b"")
r = run(["-v", "-u", "f"], d)
check("empty-remove", r.returncode == 0 and not os.path.exists(d + "/f"), r.stderr)
d = fresh(); mk(d, "f")
r = run(["-n", "0", "-u", "f"], d)
check("n0-remove", r.returncode == 0 and not os.path.exists(d + "/f"))

# --- removal modes ---
for mode in ["unlink", "wipe", "wipesync"]:
    d = fresh(); mk(d, "f")
    r = run(["-n", "1", f"--remove={mode}", "f"], d)
    check(f"remove-{mode}", r.returncode == 0 and os.listdir(d) == [], (r.stderr, os.listdir(d)))
d = fresh(); mk(d, "f")
r = run(["--remove=bogus", "f"], d)
check("remove-bogus", r.returncode == 1 and os.path.exists(d + "/f"))
d = fresh(); mk(d, "000"); mk(d, "00"); mk(d, "0"); mk(d, "victim", b"keepme")
# zero-name collisions must never destroy foreign files
r = run(["-n", "1", "-u", "victim"], d)
check("wipe-collision", r.returncode == 0 and open(d + "/000", "rb").read() == b"A" * 100
      and open(d + "/00", "rb").read() == b"A" * 100 and open(d + "/0", "rb").read() == b"A" * 100
      and not os.path.exists(d + "/victim"), (r.stderr, os.listdir(d)))

# --- deterministic random source ---
d = fresh(); mk(d, "rand", bytes(range(256)) * 4); mk(d, "f", b"C" * 10)
r = run(["-n", "1", "-x", "--random-source=rand", "f"], d)
check("random-source-exact", r.returncode == 0 and list(open(d + "/f", "rb").read()) == list(range(10)), r.stderr)
d = fresh(); mk(d, "rand", b"\x01\x02"); mk(d, "f", b"C" * 100)
r = run(["-n", "1", "-x", "--random-source=rand", "f"], d)
check("random-source-short-aborts", r.returncode == 1 and os.path.exists(d + "/f"), r.stderr)
d = fresh(); mk(d, "f", b"C" * 100)
r = run(["-n", "1", "--random-source=f", "f"], d)
check("random-source-is-target", r.returncode == 1 and open(d + "/f", "rb").read() == b"C" * 100, r.stderr)
d = fresh(); mk(d, "f", b"C" * 100); os.link(d + "/f", d + "/alias")
r = run(["-n", "1", "--random-source=alias", "f"], d)
check("random-source-hardlink-alias", r.returncode == 1 and open(d + "/f", "rb").read() == b"C" * 100, r.stderr)
d = fresh(); mk(d, "f")
r = run(["--random-source=nope", "f"], d)
check("random-source-missing", r.returncode == 1)
d = fresh(); os.mkfifo(d + "/fifo"); mk(d, "f")
r = run(["--random-source=fifo", "f"], d)
check("random-source-fifo-refused", r.returncode == 1, r.stderr)

# --- refusals ---
d = fresh(); mk(d, "target"); os.symlink("target", d + "/link")
r = run(["-n", "1", "link"], d)
check("symlink-refused", r.returncode == 1 and open(d + "/target", "rb").read() == b"A" * 100, r.stderr)
r = run(["-n", "0", "-z", "-x", "--follow-symlinks", "link"], d)
check("symlink-follow", r.returncode == 0 and open(d + "/target", "rb").read() == b"\0" * 100 and os.path.islink(d + "/link"), r.stderr)
r = run(["-n", "1", "--follow-symlinks", "-u", "link"], d)
check("symlink-follow-remove-link-only", r.returncode == 0 and not os.path.lexists(d + "/link") and os.path.exists(d + "/target"), r.stderr)
d = fresh(); os.mkdir(d + "/dir")
r = run(["dir"], d)
check("directory-refused", r.returncode == 1 and os.path.isdir(d + "/dir"))
d = fresh(); os.mkfifo(d + "/fifo")
r = run(["-n", "1", "fifo"], d)
check("fifo-refused-no-hang", r.returncode == 1, r.stderr)
r = run(["-n", "1", "/dev/null"], fresh())
check("char-device-refused", r.returncode == 1, r.stderr)
r = run(["-n", "1", "--allow-device", "/dev/null"], fresh())
check("char-device-needs-size", r.returncode == 1, r.stderr)
r = run(["-n", "1", "--allow-device", "-s", "10", "/dev/null"], fresh())
check("char-device-with-size", r.returncode == 0, r.stderr)
r = run(["-n", "1", "--allow-device", "-u", "-s", "10", "/dev/null"], fresh())
check("device-node-remove-refused", r.returncode == 1 and os.path.exists("/dev/null"), r.stderr)
d = fresh(); mk(d, "f", b"A" * 1000)
r = run(["-n", "1", "-s", "10", "-u", "f"], d)
check("partial-remove-refused", r.returncode == 1 and os.path.exists(d + "/f"), r.stderr)
r = run(["-n", "1", "-s", "10", "-u", "--allow-partial-remove", "f"], d)
check("partial-remove-allowed", r.returncode == 0 and not os.path.exists(d + "/f"), r.stderr)

# --- hardlinks / duplicates ---
d = fresh(); mk(d, "h1"); os.link(d + "/h1", d + "/h2")
r = run(["-n", "0", "-z", "-x", "-u", "h1"], d)
check("hardlink-warn-and-truncate", r.returncode == 0 and b"hard links" in r.stderr
      and os.path.getsize(d + "/h2") == 0 and not os.path.exists(d + "/h1"), r.stderr)
d = fresh(); mk(d, "f")
r = run(["-n", "1", "f", "f"], d)
check("duplicate-target-skipped", r.returncode == 0 and b"duplicate" in r.stderr, r.stderr)

# --- argument parsing ---
d = fresh()
for name, args in [("noargs", []), ("bad-opt", ["--bogus", "x"]), ("bad-n", ["-n", "-1", "x"]),
                   ("bad-n2", ["-n", "abc", "x"]), ("huge-n", ["-n", "999999999999999999999", "x"]),
                   ("cap-n", ["-n", "10001", "x"]), ("bad-size", ["-s", "1.5K", "x"]),
                   ("huge-size", ["-s", "999999999999999999999G", "x"]),
                   ("ambiguous", ["--ver", "x"]), ("missing-file", ["nope"])]:
    r = run(args, d)
    check(f"parse-{name}", r.returncode == 1, (args, r.returncode, r.stderr))
d = fresh(); mk(d, "f")
r = run(["--verb", "-n1", "-z", "f"], d)
check("abbrev-and-attached", r.returncode == 0 and b"pass 1/2" in r.stderr, r.stderr)
d = fresh(); mk(d, "-dashfile")
r = run(["-n", "1", "--", "-dashfile"], d)
check("dashdash", r.returncode == 0, r.stderr)
d = fresh(); mk(d, "a"); mk(d, "b")
r = run(["-n", "1", "a", "missing", "b"], d)
check("partial-failure-continues", r.returncode == 1 and open(d + "/a", "rb").read() != b"A" * 4096
      and os.path.getsize(d + "/b") == 4096, r.stderr)
r = run(["--help"], fresh())
check("help", r.returncode == 0 and b"--verify-readback" in r.stdout and b"logical" in r.stdout)
r = run(["--arabic", "--help"], fresh())
check("help-arabic", r.returncode == 0 and "الاستعمال".encode() in r.stdout)
r = run(["--version"], fresh())
check("version", r.returncode == 0 and b"0.1.0" in r.stdout)

# --- verify / dry-run / json ---
d = fresh(); mk(d, "f", b"data" * 100)
r = run(["--verify-readback", "-n", "2", "-z", "f"], d)
check("verify-ok", r.returncode == 0, r.stderr)
d = fresh(); mk(d, "f", b"data" * 100)
r = run(["--verify", "--json", "-u", "f"], d)
try:
    doc = json.loads(r.stdout)
    ok = doc["files"][0]["verified"] is True and doc["files"][0]["removed"] is True
except Exception:
    ok = False
check("verify-json", r.returncode == 0 and ok, r.stdout)
d = fresh(); mk(d, "f", b"keep")
before = os.stat(d + "/f")
r = run(["--dry-run", "-u", "f"], d)
after = os.stat(d + "/f")
check("dry-run-untouched", r.returncode == 0 and open(d + "/f", "rb").read() == b"keep"
      and before.st_mtime_ns == after.st_mtime_ns and before.st_size == after.st_size, r.stdout)
d = fresh(); mk(d, "f"); mk(d, "g")
r = run(["--json", "-n", "1", "f", "missing"], d)
try:
    doc = json.loads(r.stdout)
    ok = doc["files"][0]["ok"] is True and doc["files"][1]["ok"] is False and doc["files"][1]["error"]
except Exception:
    ok = False
check("json-per-file", r.returncode == 1 and ok, r.stdout)
r = run(["--json", "-"], fresh())
check("json-dash-refused", r.returncode == 1)
# hostile names: newline, ANSI, bidi, non-UTF8
d = fresh()
for raw in [b"evil\nname", b"evil\x1b[31mred", "evil\u202egnp".encode(), b"bad\xffname"]:
    p = os.path.join(os.fsencode(d), raw)
    with open(p, "wb") as fh:
        fh.write(b"A" * 10)
    r = subprocess.run([BIN, "--json", "-n", "1", os.fsdecode(raw)], cwd=d, capture_output=True, timeout=30)
    try:
        doc = json.loads(r.stdout)
        name = doc["files"][0]["name"]
        ok = r.returncode == 0 and "\n" not in name and "\x1b" not in name and "\u202e" not in name
    except Exception:
        ok = False
    check(f"hostile-name-{raw[:6]!r}", ok, r.stdout[:200])

# --- stdout target ---
d = fresh(); out = mk(d, "out", b"B" * 100)
with open(out, "r+b") as fh:
    r = subprocess.run([BIN, "-n", "1", "-z", "-s", "10", "-"], cwd=d, stdout=fh, stderr=subprocess.PIPE, timeout=30)
check("dash-to-file", r.returncode == 0 and open(out, "rb").read()[:10] == b"\0" * 10, r.stderr)
r = subprocess.run([BIN, "-n", "1", "-s", "10", "-"], cwd=fresh(), capture_output=True, timeout=30)
check("dash-to-pipe-refused", r.returncode == 1 and r.stdout == b"", r.stderr)

# --- patterns / verbose schedule ---
d = fresh(); mk(d, "f", b"A" * 10)
r = run(["-v", "-x", "-n", "25", "f"], d)
check("pattern-passes", r.returncode == 0 and r.stderr.count(b"pass ") == 25
      and b"pass 1/25 (random)" in r.stderr and b"pass 25/25 (random)" in r.stderr, r.stderr)
d = fresh(); mk(d, "f", b"A" * 10)
r = run(["-v", "-x", "f"], d)
check("default-3-random", r.stderr.count(b"(random)") == 3, r.stderr)

# --- differential vs GNU shred (compatible subset only) ---
if GNU:
    cases = [
        (["-n", "1", "-z", "-x"], b"A" * 100),
        (["-n", "0", "-z", "-x", "-s", "10"], b"B" * 1000),
        (["-n", "1", "-z"], b"A" * 100),
        (["-n", "0", "-z", "-x", "-s", "2K"], b"B" * 100),
    ]
    for idx, (args, data) in enumerate(cases):
        results = []
        for binary in [BIN, "shred"]:
            d = fresh(); mk(d, "f", data)
            r = run(args + ["f"], d, binary=binary)
            results.append((r.returncode, open(d + "/f", "rb").read()))
        check(f"gnu-diff-{idx}", results[0] == results[1],
              f"{results[0][0]} vs {results[1][0]}, sizes {len(results[0][1])} vs {len(results[1][1])}")
    # deterministic random pass matches GNU byte-for-byte
    results = []
    for binary in [BIN, "shred"]:
        d = fresh(); mk(d, "rand", bytes(range(256)) * 4); mk(d, "f", b"C" * 100)
        r = run(["-n", "1", "-x", "--random-source=rand", "f"], d, binary=binary)
        results.append(open(d + "/f", "rb").read())
    check("gnu-diff-random-source", results[0] == results[1])


# --- regression tests from expert/red-team review ---
d = fresh(); p = mk(d, "app", b"SECRET" * 3)
fd = os.open(p, os.O_WRONLY | os.O_APPEND)
r = subprocess.run([BIN, "-n", "1", "-z", "-"], cwd=d, stdout=fd, stderr=subprocess.PIPE, timeout=30)
os.close(fd)
check("append-stdout-refused", r.returncode == 1 and open(p, "rb").read() == b"SECRET" * 3, r.stderr)
d = fresh(); mk(d, "f")
r = run(["-n", "1", "-u", "f/"], d)
check("trailing-slash-refused", r.returncode == 1 and open(d + "/f", "rb").read() == b"A" * 100, r.stderr)
d = fresh(); mk(d, "b1"); os.link(d + "/b1", d + "/b2")
r = run(["-n", "1", "-u", "b1", "b2"], d)
check("duplicate-hardlink-both-removed", r.returncode == 0 and os.listdir(d) == [], (r.stderr, os.listdir(d)))
d = fresh(); mk(d, "rand", b"\x01" * 150); mk(d, "f1", b"A" * 100); os.link(d + "/f1", d + "/f2")
r = run(["-n", "1", "-x", "--random-source=rand", "f1", "f2"], d)
check("short-source-preflight", r.returncode == 1 and open(d + "/f1", "rb").read() == b"A" * 100, r.stderr)
d = fresh(); mk(d, "f")
r = run(["-n", "0", "--verify-readback", "f"], d)
check("verify-n0-refused", r.returncode == 1 and open(d + "/f", "rb").read() == b"A" * 100, r.stderr)
d = fresh(); mk(d, 'a"b\\c', b"A" * 10)
r = run(["--json", "-n", "1", 'a"b\\c'], d)
try:
    doc = json.loads(r.stdout)
    ok = doc["files"][0]["name"] == 'a"b\\c' and doc["files"][0]["name_escaped"] is False
except Exception:
    ok = False
check("json-name-fidelity", r.returncode == 0 and ok, r.stdout)
r = run([""], fresh())
check("empty-name", r.returncode == 1 and b"empty" in r.stderr, r.stderr)
d = fresh(); mk(d, "f", b"A" * 16384)
import threading, time
proc = subprocess.Popen([BIN, "-n", "10000", "--verify-readback", "--json", "f"], cwd=d,
                        stdout=subprocess.PIPE, stderr=subprocess.PIPE)
time.sleep(0.3)
with open(d + "/f", "ab") as fh:
    fh.write(b"APPENDED-SECRET")
out, err = proc.communicate(timeout=60)
try:
    doc = json.loads(out)
    ok = proc.returncode == 1 and doc["files"][0]["ok"] is False and doc["files"][0]["verified"] is False
except Exception:
    ok = False
check("growth-during-shred-fails", ok, (proc.returncode, out[:200], err[:200]))
d = fresh(); p = mk(d, "f", b"A" * 100); os.chmod(p, 0o4644)
r = run(["-n", "1", "-z", "-x", "f"], d)
check("setuid-restored", r.returncode == 0 and (os.stat(p).st_mode & 0o7777) == 0o4644,
      oct(os.stat(p).st_mode & 0o7777))

print(f"{passed} passed, {failed} failed")
for f in failures:
    print("FAIL", f)
sys.exit(1 if failed else 0)
