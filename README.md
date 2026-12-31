# shred-rust

A clean-room rewrite of the GNU `shred` command (coreutils; latest
upstream 9.13 at time of writing, behaviour probed against the
installed 9.4 binary and its manual) in rust. No upstream code was
read or copied. 

> **Honest claim:** this overwrites the *logical* content of regular
> files and optionally removes the name. It does **not** guarantee
> physical erasure on SSDs, copy-on-write filesystems (Btrfs/ZFS),
> journaling filesystems, snapshots, RAID, or backups. For a physical
> guarantee, encrypt the whole disk and destroy the key. One random
> pass is enough for logical overwrite on modern media; extra passes
> are GNU compatibility, not extra security.

## Download

Linux x86_64 tarball: https://github.com/owlsfiles-ai/shred-rust/releases/download/v0.1.0/shred-rust-0.1.0-linux-x86_64.tar.gz
(verify against the SHA256SUMS in the release). Or build on Linux x86_64: `cargo build --release` (no dependencies; other architectures are refused at compile time because the stat layout is x86_64-specific).

## Usage

```
shred-rust [OPTION]... FILE...
```

GNU-compatible core: `-f/--force`, `-n/--iterations=N` (default 3),
`--random-source=FILE`, `-s/--size=N` (suffixes `c b B K M G T P E`,
`KB..EB`, `KiB..EiB`), `-u/--remove[=unlink|wipe|wipesync]`,
`-v/--verbose`, `-x/--exact`, `-z/--zero`, `FILE=-` shreds stdout
when it is a regular file, unambiguous long-option abbreviations.

New: `--verify-readback` (read back and compare a hash of the final
pass — a logical check, printed as such, never proof of physical
erasure), `--dry-run` (plan only, touches nothing), `--json`
(per-file report; hostile filenames are escaped and also given as
`name_b64`), `--arabic` (Arabic help and banner; progress/error messages stay English, JSON keys stable).

## Declared differences from GNU shred (safety adaptations)

- Symlinks are refused by default; `--follow-symlinks` overwrites the
  target content and removal removes the link name only.
- Devices are refused by default. `--allow-device` permits shredding
  device contents (character devices also require `--size`, because
  GNU shred without a size writes to `/dev/zero` forever — verified);
  removing a device node needs the separate
  `--allow-remove-device-node`, decided before any writing.
- FIFOs, sockets and directories are always refused.
- Removal quarantines the name first with
  `renameat2(RENAME_NOREPLACE)` to an unpredictable name, verifies
  dev/ino, then (for wipe/wipesync) walks decreasing zero names with
  `RENAME_NOREPLACE`, skipping collisions instead of replacing
  foreign files, and fsyncs the directory. Everything is anchored to
  a parent dirfd opened once, so swapping an intermediate symlink
  cannot redirect removal (the class of race coreutils 9.13 fixed).
  A writer with permission in the parent directory can still cause an
  abort; it cannot make this tool delete a different file.
- `--force` chmods only after `EACCES`, via an `O_PATH` descriptor
  (`fchmodat2(AT_EMPTY_PATH)`, `/proc/self/fd` fallback), adds only
  the minimal owner/group write bit (plus read with
  `--verify-readback`), refuses to make another user's file
  world-writable, and restores the original mode if not removing.
- `--random-source` must not be any target (checked by dev/ino
  against every target, including hardlink aliases, before touching
  anything), is read exactly, and EOF aborts — bytes are never
  recycled.
- `--size` smaller than the file with `--remove` is refused unless
  `--allow-partial-remove` (the tail would remain).
- Iterations are capped at 10000. Hardlink, duplicate-target and
  sparse-file warnings are printed. Any pass/fsync/verify failure
  aborts that file without removal; exit status is non-zero if any
  file failed.
- Removal is refused before shredding if the parent directory is
  not writable (or sticky-bit ownership forbids unlinking), instead
  of shredding first and failing afterwards.
- Appending writers are detected: if the file grows during
  shredding, the run fails and says the appended tail was not
  shredded. In-place same-size concurrent writes cannot be detected
  (no mandatory locking on Linux); `renameat2(RENAME_NOREPLACE)`
  needs a reasonably modern kernel/filesystem.
- The pattern-pass schedule is behaviour-compatible with GNU
  (n≤3 all random; otherwise first/last random with shuffled fixed
  patterns), not byte-identical to GNU's shuffle.
- SIGINT/SIGTERM abort without removal (exit 130).

## Verification

Shared test suite (`tests/cli_tests.py`, same file in both siblings):
80 checks per build, run inside a bubblewrap sandbox, including
differential cases against GNU shred (zero/size/rounding and a
deterministic `--random-source` pass match byte-for-byte), removal
collision, symlink/device/FIFO refusals, hostile filenames, JSON,
dry-run untouched, stdout rules. Plus permission tests as an
unprivileged user (`000 --force` with mode restore, `222
--verify-readback` fails before shredding, other-owner force
refused), a rename-swap race test (victim file never deleted), and
400-case argument fuzzing with no hangs or unexpected exit codes.

## License

GPL-3.0-or-later. See `LICENSE`.

## العربية

إعادة كتابة نظيفة لأداة GNU `shred` بلغة rust. الادعاء الصادق:
كتابة فوق المحتوى المنطقي للملفات العادية وحذف الاسم اختياريًا،
لا محو فيزيائي مضمون على SSD وأنظمة CoW واللقطات والنسخ
الاحتياطية؛ الضمانة الفيزيائية تشفير القرص كاملًا وإتلاف المفتاح.
الروابط الرمزية والأجهزة مرفوضة افتراضيًا، والحذف يعزل الاسم
بـ`renameat2(RENAME_NOREPLACE)` ويتحقق من الهوية قبل الحذف.
`--arabic --help` للمساعدة العربية، و`--dry-run` لعرض الخطة دون
لمس، و`--verify-readback` لتحقق منطقي بالقراءة الراجعة.
