//! shred-rust — clean-room rewrite of the GNU `shred` command
//! (coreutils; latest upstream 9.13 at time of writing, behaviour probed
//! against the installed 9.4 binary and its manual). No upstream code was
//! read or copied.
//!
//! Honest claim: this overwrites the *logical* content of regular files
//! and optionally removes the name. It does NOT guarantee physical
//! erasure on SSDs, copy-on-write filesystems (Btrfs/ZFS), journaling
//! filesystems, snapshots, RAID, or backups. For a physical guarantee,
//! encrypt the whole disk and destroy the key.
//!
//! Safety adaptations over GNU shred (all declared in --help/README):
//! symlinks and devices are refused by default, removal quarantines the
//! name with renameat2(RENAME_NOREPLACE) to a random name and verifies
//! dev/ino before unlinking, --force chmods only on EACCES via an
//! O_PATH descriptor and restores the mode, and --verify-readback /
//! --dry-run / --json / --arabic are new.

#[cfg(not(target_arch = "x86_64"))]
compile_error!("shred-rust currently supports Linux x86_64 only (stat layout); see README");

use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::sync::atomic::{AtomicBool, Ordering};

const VERSION: &str = "0.1.0";
const BUF: usize = 256 * 1024;
const MAX_ITERATIONS: u64 = 10_000;

// Linux generic flag values (x86_64/aarch64/arm/riscv agree on these).
const O_RDONLY: i32 = 0;
const O_WRONLY: i32 = 1;
const O_RDWR: i32 = 2;
const O_NONBLOCK: i32 = 0o4000;
const O_DIRECTORY: i32 = 0o200000;
const O_NOFOLLOW: i32 = 0o400000;
const O_CLOEXEC: i32 = 0o2000000;
const O_NOATIME: i32 = 0o1000000;
const O_PATH: i32 = 0o10000000;
const AT_FDCWD: i32 = -100;
const AT_SYMLINK_NOFOLLOW: i32 = 0x100;
const AT_EMPTY_PATH: i32 = 0x1000;
const RENAME_NOREPLACE: u32 = 1;
const BLKGETSIZE64: u64 = 0x8008_1272;
const POSIX_FADV_DONTNEED: i32 = 4;

const S_IFMT: u32 = 0o170000;
const S_IFREG: u32 = 0o100000;
const S_IFDIR: u32 = 0o040000;
const S_IFLNK: u32 = 0o120000;
const S_IFBLK: u32 = 0o060000;
const S_IFCHR: u32 = 0o020000;
const S_IFIFO: u32 = 0o010000;
const S_IFSOCK: u32 = 0o140000;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Stat {
    dev: u64,
    ino: u64,
    nlink: u64,
    mode: u32,
    uid: u32,
    gid: u32,
    _pad0: u32,
    rdev: u64,
    size: i64,
    blksize: i64,
    blocks: i64,
    atime: i64,
    atime_nsec: i64,
    mtime: i64,
    mtime_nsec: i64,
    ctime: i64,
    ctime_nsec: i64,
    _reserved: [i64; 3],
}

extern "C" {
    fn openat(dirfd: i32, path: *const u8, flags: i32, ...) -> i32;
    fn close(fd: i32) -> i32;
    fn fstat(fd: i32, st: *mut Stat) -> i32;
    fn fstatat(dirfd: i32, path: *const u8, st: *mut Stat, flags: i32) -> i32;
    fn renameat2(olddirfd: i32, old: *const u8, newdirfd: i32, new: *const u8, flags: u32) -> i32;
    fn unlinkat(dirfd: i32, path: *const u8, flags: i32) -> i32;
    fn fsync(fd: i32) -> i32;
    fn ftruncate(fd: i32, len: i64) -> i32;
    fn fchmod(fd: i32, mode: u32) -> i32;
    fn syscall(num: i64, ...) -> i64;
    fn chmod(path: *const u8, mode: u32) -> i32;
    fn pread(fd: i32, buf: *mut u8, count: usize, offset: i64) -> isize;
    fn pwrite(fd: i32, buf: *const u8, count: usize, offset: i64) -> isize;
    fn read(fd: i32, buf: *mut u8, count: usize) -> isize;
    fn ioctl(fd: i32, request: u64, ...) -> i32;
    fn getrandom(buf: *mut u8, len: usize, flags: u32) -> isize;
    fn posix_fadvise(fd: i32, offset: i64, len: i64, advice: i32) -> i32;
    fn geteuid() -> u32;
    fn getegid() -> u32;
    fn isatty(fd: i32) -> i32;
    fn fcntl(fd: i32, cmd: i32, ...) -> i32;
    fn faccessat(dirfd: i32, path: *const u8, mode: i32, flags: i32) -> i32;
    fn signal(signum: i32, handler: usize) -> usize;
    fn __errno_location() -> *mut i32;
}

fn errno() -> i32 {
    unsafe { *__errno_location() }
}
fn err_str(e: i32) -> String {
    // strerror via std::io::Error for the message text.
    std::io::Error::from_raw_os_error(e).to_string()
}

static INTERRUPTED: AtomicBool = AtomicBool::new(false);
extern "C" fn on_signal(_sig: i32) {
    INTERRUPTED.store(true, Ordering::SeqCst);
}

fn write_out(text: &str) {
    use std::io::Write;
    let _ = std::io::stdout().lock().write_all(text.as_bytes());
}
fn cstring(bytes: &[u8]) -> Option<Vec<u8>> {
    if bytes.contains(&0) {
        return None;
    }
    let mut v = bytes.to_vec();
    v.push(0);
    Some(v)
}

// ---------- name escaping (terminal / log / JSON safety) ----------

fn is_bidi_or_control(cp: u32) -> bool {
    matches!(cp,
        0x00..=0x1f | 0x7f..=0x9f | 0x061c | 0x200e | 0x200f |
        0x202a..=0x202e | 0x2066..=0x2069 | 0xfeff)
}

/// Escape a raw filename for human output: valid UTF-8 kept except
/// control/bidi codepoints; invalid bytes shown as \xNN.
fn escape_name(bytes: &[u8]) -> String {
    let mut out = String::new();
    let mut i = 0;
    while i < bytes.len() {
        match std::str::from_utf8(&bytes[i..]) {
            Ok(s) => {
                for ch in s.chars() {
                    push_escaped(&mut out, ch);
                }
                break;
            }
            Err(e) => {
                let valid = e.valid_up_to();
                let s = unsafe { std::str::from_utf8_unchecked(&bytes[i..i + valid]) };
                for ch in s.chars() {
                    push_escaped(&mut out, ch);
                }
                let bad = e.error_len().unwrap_or(bytes.len() - i - valid);
                for b in &bytes[i + valid..i + valid + bad] {
                    out.push_str(&format!("\\x{:02x}", b));
                }
                i += valid + bad;
            }
        }
    }
    out
}
fn push_escaped(out: &mut String, ch: char) {
    match ch {
        '\n' => out.push_str("\\n"),
        '\r' => out.push_str("\\r"),
        '\t' => out.push_str("\\t"),
        '\\' => out.push_str("\\\\"),
        c if is_bidi_or_control(c as u32) => {
            out.push_str(&format!("\\u{{{:x}}}", c as u32));
        }
        c => out.push(c),
    }
}
fn json_escape(s: &str) -> String {
    let mut out = String::new();
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}
fn b64(data: &[u8]) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 { T[(n >> 6) as usize & 63] as char } else { '=' });
        out.push(if chunk.len() > 2 { T[n as usize & 63] as char } else { '=' });
    }
    out
}

// ---------- options ----------

#[derive(Clone, Copy, PartialEq)]
enum RemoveHow {
    Unlink,
    Wipe,
    Wipesync,
}

struct Opts {
    force: bool,
    iterations: u64,
    random_source: Option<OsString>,
    size: Option<u64>,
    remove: Option<RemoveHow>,
    verbose: bool,
    exact: bool,
    zero: bool,
    verify: bool,
    dry_run: bool,
    json: bool,
    arabic: bool,
    follow_symlinks: bool,
    allow_device: bool,
    allow_remove_device_node: bool,
    allow_partial_remove: bool,
    files: Vec<OsString>,
}

impl Default for Opts {
    fn default() -> Self {
        Opts {
            force: false,
            iterations: 3,
            random_source: None,
            size: None,
            remove: None,
            verbose: false,
            exact: false,
            zero: false,
            verify: false,
            dry_run: false,
            json: false,
            arabic: false,
            follow_symlinks: false,
            allow_device: false,
            allow_remove_device_node: false,
            allow_partial_remove: false,
            files: Vec::new(),
        }
    }
}

fn parse_iterations(s: &str) -> Result<u64, String> {
    let s = s.strip_prefix('+').unwrap_or(s);
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        let v = u64::from_str_radix(hex, 16)
            .map_err(|_| format!("invalid number of passes: '{}'", escape_name(s.as_bytes())))?;
        if v > MAX_ITERATIONS {
            return Err(format!("invalid number of passes: '{}': exceeds the safety cap of {}", escape_name(s.as_bytes()), MAX_ITERATIONS));
        }
        return Ok(v);
    }
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid number of passes: '{}'", escape_name(s.as_bytes())));
    }
    let v: u64 = s
        .parse()
        .map_err(|_| format!("invalid number of passes: '{}': value too large", escape_name(s.as_bytes())))?;
    if v > MAX_ITERATIONS {
        return Err(format!(
            "invalid number of passes: '{}': exceeds the safety cap of {}",
            escape_name(s.as_bytes()),
            MAX_ITERATIONS
        ));
    }
    Ok(v)
}

/// GNU-style size: c=1, b=512, B/K/M/G/T/P/E = 1024^n, KB/MB.. = 1000^n,
/// KiB/MiB.. = 1024^n, k = 1024. Overflow-checked, capped at i64::MAX.
fn parse_size(s: &str) -> Result<u64, String> {
    let bad = || format!("invalid file size: '{}'", escape_name(s.as_bytes()));
    let s = s.strip_prefix('+').unwrap_or(s);
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        let v = u64::from_str_radix(hex, 16).map_err(|_| bad())?;
        if v > i64::MAX as u64 { return Err(bad()); }
        return Ok(v);
    }
    let digits: usize = s.bytes().take_while(|b| b.is_ascii_digit()).count();
    if digits == 0 {
        return Err(bad());
    }
    let (num, suffix) = s.split_at(digits);
    let mut v: u64 = num.parse().map_err(|_| bad())?;
    let mult: u64 = match suffix {
        "" | "c" => 1,
        "b" => 512,
        "B" | "K" | "k" | "KiB" => 1024,
        "M" | "MiB" => 1024u64.pow(2),
        "G" | "GiB" => 1024u64.pow(3),
        "T" | "TiB" => 1024u64.pow(4),
        "P" | "PiB" => 1024u64.pow(5),
        "E" | "EiB" => 1024u64.pow(6),
        "KB" | "kB" => 1000,
        "MB" => 1000u64.pow(2),
        "GB" => 1000u64.pow(3),
        "TB" => 1000u64.pow(4),
        "PB" => 1000u64.pow(5),
        "EB" => 1000u64.pow(6),
        _ => return Err(bad()),
    };
    v = v.checked_mul(mult).ok_or_else(bad)?;
    if v > i64::MAX as u64 {
        return Err(bad());
    }
    Ok(v)
}

const LONG_OPTS: &[(&str, bool)] = &[
    ("force", false),
    ("iterations", true),
    ("random-source", true),
    ("size", true),
    ("remove", false), // optional value, only via =
    ("verbose", false),
    ("exact", false),
    ("zero", false),
    ("verify-readback", false),
    ("verify", false),
    ("dry-run", false),
    ("json", false),
    ("arabic", false),
    ("follow-symlinks", false),
    ("allow-device", false),
    ("allow-remove-device-node", false),
    ("allow-partial-remove", false),
    ("help", false),
    ("version", false),
];

enum ParseResult {
    Run(Opts),
    Exit(i32),
}

fn parse_args(args: &[OsString]) -> ParseResult {
    let mut o = Opts::default();
    let mut i = 0;
    let mut only_files = false;
    // --arabic may appear anywhere; pre-scan so errors can be Arabic.
    o.arabic = args.iter().any(|a| a.as_bytes() == b"--arabic");
    let fail = |o: &Opts, msg: String| -> ParseResult {
        eprintln!("shred-rust: {}", msg);
        if o.arabic {
            eprintln!("جرّب «shred-rust --arabic --help» لمزيد من المعلومات.");
        } else {
            eprintln!("Try 'shred-rust --help' for more information.");
        }
        ParseResult::Exit(1)
    };
    while i < args.len() {
        let arg = &args[i];
        let bytes = arg.as_bytes();
        i += 1;
        if only_files || bytes == b"-" || !bytes.starts_with(b"-") || bytes.len() == 1 {
            o.files.push(arg.clone());
            continue;
        }
        if bytes == b"--" {
            only_files = true;
            continue;
        }
        if bytes.starts_with(b"--") {
            let body = &bytes[2..];
            let (name_b, inline_val): (&[u8], Option<OsString>) =
                match body.iter().position(|&c| c == b'=') {
                    Some(p) => (
                        &body[..p],
                        Some(OsString::from_vec(body[p + 1..].to_vec())),
                    ),
                    None => (body, None),
                };
            let name = String::from_utf8_lossy(name_b).into_owned();
            // exact match wins; else unique prefix (GNU getopt_long style)
            let exact: Vec<&(&str, bool)> =
                LONG_OPTS.iter().filter(|(n, _)| *n == name).collect();
            let matches: Vec<&(&str, bool)> = if !exact.is_empty() {
                exact
            } else {
                LONG_OPTS
                    .iter()
                    .filter(|(n, _)| n.starts_with(&name) && !name.is_empty())
                    .collect()
            };
            if matches.is_empty() {
                return fail(&o, format!("unrecognized option '--{}'", escape_name(name_b)));
            }
            if matches.len() > 1 {
                let list: Vec<String> = matches.iter().map(|(n, _)| format!("--{}", n)).collect();
                return fail(
                    &o,
                    format!("option '--{}' is ambiguous; possibilities: {}", escape_name(name_b), list.join(" ")),
                );
            }
            let (lname, needs_val) = *matches[0];
            let mut val = inline_val;
            if needs_val && val.is_none() {
                if i >= args.len() {
                    return fail(&o, format!("option '--{}' requires an argument", lname));
                }
                val = Some(args[i].clone());
                i += 1;
            }
            if !needs_val && lname != "remove" && val.is_some() {
                return fail(&o, format!("option '--{}' doesn't allow an argument", lname));
            }
            match apply_long(&mut o, lname, val) {
                Ok(Some(code)) => return ParseResult::Exit(code),
                Ok(None) => {}
                Err(msg) => return fail(&o, msg),
            }
            continue;
        }
        // short options, possibly combined; -n/-s take the rest or next arg
        let mut j = 1;
        while j < bytes.len() {
            let c = bytes[j] as char;
            j += 1;
            match c {
                'f' => o.force = true,
                'v' => o.verbose = true,
                'x' => o.exact = true,
                'z' => o.zero = true,
                'u' => o.remove = Some(RemoveHow::Wipesync),
                'h' => {
                    write_out(&help_text(o.arabic));
                    return ParseResult::Exit(0);
                }
                'V' => {
                    write_out(&format!("shred-rust {} (clean-room GNU shred rewrite; logical overwrite, not physical erasure)\n", VERSION));
                    return ParseResult::Exit(0);
                }
                'n' | 's' => {
                    let v: OsString = if j < bytes.len() {
                        OsString::from_vec(bytes[j..].to_vec())
                    } else if i < args.len() {
                        let v = args[i].clone();
                        i += 1;
                        v
                    } else {
                        return fail(&o, format!("option requires an argument -- '{}'", c));
                    };
                    j = bytes.len();
                    let vs = v.to_string_lossy().into_owned();
                    if c == 'n' {
                        match parse_iterations(&vs) {
                            Ok(n) => o.iterations = n,
                            Err(m) => return fail(&o, m),
                        }
                    } else {
                        match parse_size(&vs) {
                            Ok(n) => o.size = Some(n),
                            Err(m) => return fail(&o, m),
                        }
                    }
                }
                _ => return fail(&o, format!("invalid option -- '{}'", c)),
            }
        }
    }
    if o.files.is_empty() {
        return fail(&o, "missing file operand".to_string());
    }
    if o.verify && o.iterations == 0 && !o.zero {
        return fail(&o, "--verify-readback with -n 0 and no --zero: there is no pass to verify".to_string());
    }
    if o.json && o.files.iter().any(|f| f.as_bytes() == b"-") {
        return fail(
            &o,
            "--json cannot be combined with shredding stdout ('-'): both would write to stdout".to_string(),
        );
    }
    ParseResult::Run(o)
}

fn apply_long(o: &mut Opts, name: &str, val: Option<OsString>) -> Result<Option<i32>, String> {
    match name {
        "force" => o.force = true,
        "verbose" => o.verbose = true,
        "exact" => o.exact = true,
        "zero" => o.zero = true,
        "verify-readback" | "verify" => o.verify = true,
        "dry-run" => o.dry_run = true,
        "json" => o.json = true,
        "arabic" => o.arabic = true,
        "follow-symlinks" => o.follow_symlinks = true,
        "allow-device" => o.allow_device = true,
        "allow-remove-device-node" => o.allow_remove_device_node = true,
        "allow-partial-remove" => o.allow_partial_remove = true,
        "iterations" => {
            o.iterations = parse_iterations(&val.unwrap().to_string_lossy())?;
        }
        "size" => {
            o.size = Some(parse_size(&val.unwrap().to_string_lossy())?);
        }
        "random-source" => o.random_source = val,
        "remove" => {
            o.remove = Some(match val {
                None => RemoveHow::Wipesync,
                Some(v) => match v.to_string_lossy().as_ref() {
                    "unlink" => RemoveHow::Unlink,
                    "wipe" => RemoveHow::Wipe,
                    "wipesync" => RemoveHow::Wipesync,
                    other => {
                        return Err(format!(
                            "invalid argument '{}' for '--remove'\nValid arguments are:\n  - 'unlink'\n  - 'wipe'\n  - 'wipesync'",
                            escape_name(other.as_bytes())
                        ))
                    }
                },
            });
        }
        "help" => {
            write_out(&help_text(o.arabic));
            return Ok(Some(0));
        }
        "version" => {
            write_out(&format!("shred-rust {} (clean-room GNU shred rewrite; logical overwrite, not physical erasure)\n", VERSION));
            return Ok(Some(0));
        }
        _ => unreachable!(),
    }
    Ok(None)
}

fn help_text(arabic: bool) -> String {
    if arabic {
        return format!(
"shred-rust {VERSION} — إعادة كتابة نظيفة لأداة GNU shred
الاستعمال: shred-rust [خيارات] ملف...
يكتب فوق الملفات مرارًا لتصعيب استرجاع بياناتها، ثم يحذف الاسم اختياريًا.
إن كان الملف «-» مُزِّق stdout إن كان ملفًا عاديًا.

  -f, --force          تعديل الصلاحيات للسماح بالكتابة عند الحاجة فقط
                         (تُستعاد الصلاحيات الأصلية إن لم يُحذف الملف)
  -n, --iterations=N   الكتابة N مرة بدل الافتراضي (3)، بحد أقصى {MAX_ITERATIONS}
      --random-source=ملف  بايتات العشوائية من ملف (قراءة دقيقة، لا إعادة تدوير)
  -s, --size=N         تمزيق هذا العدد من البايتات (لواحق مثل K وM وG وKB وKiB)
  -u, --remove[=HOW]   حذف الملف بعد الكتابة؛ HOW: unlink أو wipe أو wipesync
                         (الافتراضي wipesync)
  -v, --verbose        إظهار التقدم
  -x, --exact          عدم تقريب حجم الملف لأقرب كتلة كاملة
  -z, --zero           تمريرة أخيرة بالأصفار لإخفاء التمزيق
      --verify-readback (--verify)  قراءة راجعة ومقارنة تجزئة التمريرة الأخيرة
                         (تحقق منطقي فقط، لا يثبت محوًا فيزيائيًا)
      --dry-run        عرض الخطة دون لمس أي ملف
      --json           تقرير JSON لكل ملف (لا يجتمع مع «-»)
      --follow-symlinks  اتباع الروابط الرمزية (الافتراضي رفضها؛ الحذف يزيل الرابط)
      --allow-device   السماح بتمزيق محتوى جهاز (جهاز الحروف يحتاج --size)
      --allow-remove-device-node  السماح بحذف عقدة جهاز نفسها
      --allow-partial-remove  السماح بالحذف مع --size أصغر من الملف
      --arabic         مساعدة وشريط عربيان (رسائل التقدم والخطأ إنجليزية)
  -h, --help           هذه المساعدة
  -V, --version        النسخة

تحذير: هذا يكتب فوق المحتوى المنطقي فقط. على SSD وأنظمة CoW
(Btrfs/ZFS) واللقطات والنسخ الاحتياطية قد تبقى نسخ فيزيائية لا تصلها
الكتابة. الضمانة الفيزيائية: تشفير القرص كاملًا وإتلاف المفتاح.
الروابط الرمزية والأجهزة وFIFO مرفوضة افتراضيًا خلافًا لـGNU، لأمانك.
");
    }
    format!(
"shred-rust {VERSION} — clean-room rewrite of GNU shred
Usage: shred-rust [OPTION]... FILE...
Overwrite the specified FILE(s) repeatedly, in order to make it harder
to recover the data, and optionally remove the name.
If FILE is -, shred standard output (only if it is a regular file).

  -f, --force          change permissions to allow writing if necessary
                         (original mode is restored if not removing)
  -n, --iterations=N   overwrite N times instead of the default (3),
                         safety cap {MAX_ITERATIONS}
      --random-source=FILE  get random bytes from FILE (exact reads,
                         never recycled, EOF aborts)
  -s, --size=N         shred this many bytes (suffixes like K, M, G,
                         KB, KiB accepted)
  -u, --remove[=HOW]   remove file after overwriting; HOW is unlink,
                         wipe or wipesync (default wipesync)
  -v, --verbose        show progress
  -x, --exact          do not round file size up to the next full block
  -z, --zero           add a final overwrite with zeros to hide shredding
      --verify-readback (--verify)  read back and compare a hash of the final pass
                         (logical check only; not physical erasure)
      --dry-run        print the plan, touch nothing
      --json           per-file JSON report (cannot combine with '-')
      --follow-symlinks  follow symlinks (default: refuse; removal
                         removes the link, not the target name)
      --allow-device   allow shredding device contents (character
                         devices also require --size)
      --allow-remove-device-node  allow removing a device node itself
      --allow-partial-remove  allow --remove with --size smaller than
                         the file (the tail would remain)
      --arabic         Arabic help and banner (progress/error messages stay English)
  -h, --help           display this help and exit
  -V, --version        output version information and exit

CAUTION: this overwrites logical content only. On SSDs, copy-on-write
filesystems (Btrfs/ZFS), journaling filesystems, snapshots and backups,
physical copies may remain beyond the reach of overwriting. For a
physical guarantee, encrypt the whole disk and destroy the key.
Unlike GNU shred, symlinks, devices and FIFOs are refused by default.
Removal quarantines the name via renameat2(RENAME_NOREPLACE) to a
random name and verifies dev/ino before unlinking.
")
}

// ---------- random source ----------

struct RandomSource {
    fd: i32, // -1 = getrandom
    name: String,
}

impl RandomSource {
    fn fill(&mut self, buf: &mut [u8]) -> Result<(), String> {
        if self.fd < 0 {
            let mut done = 0;
            while done < buf.len() {
                let r = unsafe { getrandom(buf[done..].as_mut_ptr(), buf.len() - done, 0) };
                if r < 0 {
                    let e = errno();
                    if e == 4 {
                        continue; // EINTR
                    }
                    return Err(format!("getrandom failed: {}", err_str(e)));
                }
                if r == 0 {
                    return Err("getrandom returned no bytes".to_string());
                }
                done += r as usize;
            }
            Ok(())
        } else {
            let mut done = 0;
            while done < buf.len() {
                let r = unsafe { read(self.fd, buf[done..].as_mut_ptr(), buf.len() - done) };
                if r < 0 {
                    let e = errno();
                    if e == 4 || e == 11 {
                        // EINTR/EAGAIN
                        std::thread::yield_now();
                        continue;
                    }
                    return Err(format!("{}: {}", self.name, err_str(e)));
                }
                if r == 0 {
                    return Err(format!(
                        "{}: end of file (random source exhausted; refusing to recycle bytes)",
                        self.name
                    ));
                }
                done += r as usize;
            }
            Ok(())
        }
    }
    fn byte(&mut self) -> Result<u8, String> {
        let mut b = [0u8; 1];
        self.fill(&mut b)?;
        Ok(b[0])
    }
}

// ---------- pass schedule ----------

#[derive(Clone, Copy, PartialEq)]
enum Pass {
    Random,
    Pattern([u8; 3]),
    Zero,
}
impl Pass {
    fn label(&self) -> String {
        match self {
            Pass::Random => "random".to_string(),
            Pass::Zero => "000000".to_string(),
            Pass::Pattern(p) => format!("{:02x}{:02x}{:02x}", p[0], p[1], p[2]),
        }
    }
}

const PATTERNS: &[[u8; 3]] = &[
    [0x00, 0x00, 0x00], [0xff, 0xff, 0xff], [0x55, 0x55, 0x55], [0xaa, 0xaa, 0xaa],
    [0x11, 0x11, 0x11], [0x22, 0x22, 0x22], [0x33, 0x33, 0x33], [0x44, 0x44, 0x44],
    [0x66, 0x66, 0x66], [0x77, 0x77, 0x77], [0x88, 0x88, 0x88], [0x99, 0x99, 0x99],
    [0xbb, 0xbb, 0xbb], [0xcc, 0xcc, 0xcc], [0xdd, 0xdd, 0xdd], [0xee, 0xee, 0xee],
    [0x24, 0x92, 0x49], [0x49, 0x24, 0x92], [0x92, 0x49, 0x24],
    [0x6d, 0xb6, 0xdb], [0xb6, 0xdb, 0x6d], [0xdb, 0x6d, 0xb6],
];

/// Behaviour-compatible with GNU (n<=3 all random; otherwise first/last
/// random with shuffled fixed patterns between), not byte-identical to
/// GNU's shuffle. Shuffle draws from the random source, so a short
/// --random-source fails before anything is written.
fn schedule(iterations: u64, zero: bool, src: &mut RandomSource) -> Result<Vec<Pass>, String> {
    let mut passes = Vec::new();
    if iterations <= 3 {
        for _ in 0..iterations {
            passes.push(Pass::Random);
        }
    } else {
        let mut pats: Vec<[u8; 3]> = PATTERNS.to_vec();
        // Fisher-Yates with source bytes (rejection-free modulo bias is
        // irrelevant here: pattern order is not a secret).
        for k in (1..pats.len()).rev() {
            let j = (src.byte()? as usize) % (k + 1);
            pats.swap(k, j);
        }
        passes.push(Pass::Random);
        let middle = iterations - 2;
        let mut pi = 0usize;
        for m in 0..middle {
            if m % 4 == 3 {
                passes.push(Pass::Random);
            } else {
                passes.push(Pass::Pattern(pats[pi % pats.len()]));
                pi += 1;
            }
        }
        passes.push(Pass::Random);
    }
    if zero {
        passes.push(Pass::Zero);
    }
    Ok(passes)
}

// ---------- hashing for verify-readback (in-memory only) ----------

struct Hash {
    a: u64,
    b: u64,
}
impl Hash {
    fn new() -> Self {
        Hash { a: 0xcbf29ce484222325, b: 0x84222325cbf29ce4 }
    }
    fn update(&mut self, data: &[u8]) {
        for &x in data {
            self.a ^= x as u64;
            self.a = self.a.wrapping_mul(0x100000001b3);
            self.b = self.b.wrapping_add(x as u64).rotate_left(13);
            self.b = self.b.wrapping_mul(0xff51afd7ed558ccd);
        }
    }
}

// ---------- per-file report ----------

struct Report {
    name: OsString,
    ok: bool,
    bytes: u64,
    passes: u64,
    removed: bool,
    verified: Option<bool>,
    nlink: u64,
    warnings: Vec<String>,
    error: Option<String>,
    current_name: Option<String>,
}
impl Report {
    fn new(name: &OsString) -> Self {
        Report {
            name: name.clone(),
            ok: false,
            bytes: 0,
            passes: 0,
            removed: false,
            verified: None,
            nlink: 0,
            warnings: Vec::new(),
            error: None,
            current_name: None,
        }
    }
}

struct Ctx<'a> {
    o: &'a Opts,
    src: RandomSource,
    src_id: Option<(u64, u64)>,
    seen: Vec<(u64, u64)>, // dev/ino successfully shredded (duplicate targets)
}

fn warn(o: &Opts, rep: &mut Report, msg: String) {
    if !o.json {
        eprintln!("shred-rust: {}: warning: {}", escape_name(rep.name.as_bytes()), msg);
    }
    rep.warnings.push(msg);
}
fn verbose(o: &Opts, name: &[u8], msg: &str) {
    if o.verbose {
        eprintln!("shred-rust: {}: {}", escape_name(name), msg);
    }
}

// ---------- low-level helpers ----------

fn stat_at(dirfd: i32, leaf: &[u8], follow: bool) -> Result<Stat, i32> {
    let c = cstring(leaf).ok_or(22)?;
    let mut st = Stat::default();
    let flags = if follow { 0 } else { AT_SYMLINK_NOFOLLOW };
    let r = unsafe { fstatat(dirfd, c.as_ptr(), &mut st, flags) };
    if r != 0 {
        return Err(errno());
    }
    Ok(st)
}
fn stat_fd(fd: i32) -> Result<Stat, i32> {
    let mut st = Stat::default();
    if unsafe { fstat(fd, &mut st) } != 0 {
        return Err(errno());
    }
    Ok(st)
}

/// Split path into (parent bytes, leaf bytes). Parent "" means ".".
fn split_path(path: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let mut end = path.len();
    while end > 1 && path[end - 1] == b'/' {
        end -= 1;
    }
    let p = &path[..end];
    match p.iter().rposition(|&c| c == b'/') {
        None => (b".".to_vec(), p.to_vec()),
        Some(0) => (b"/".to_vec(), p[1..].to_vec()),
        Some(idx) => (p[..idx].to_vec(), p[idx + 1..].to_vec()),
    }
}

fn open_parent(parent: &[u8]) -> Result<i32, i32> {
    let c = cstring(parent).ok_or(22)?;
    // Follow symlinks in the parent path once, at open time; afterwards
    // everything is anchored to this dirfd, so swapping an intermediate
    // symlink later cannot redirect rename/unlink (coreutils 9.13 fix).
    // O_PATH: works even when the parent directory is execute-only
    // (0111/0333), where O_RDONLY would fail but GNU shred succeeds.
    let fd = unsafe {
        openat(AT_FDCWD, c.as_ptr(), O_PATH | O_DIRECTORY | O_CLOEXEC)
    };
    if fd < 0 {
        return Err(errno());
    }
    Ok(fd)
}

fn kind_name(mode: u32) -> &'static str {
    match mode & S_IFMT {
        S_IFREG => "regular file",
        S_IFDIR => "directory",
        S_IFLNK => "symbolic link",
        S_IFBLK => "block device",
        S_IFCHR => "character device",
        S_IFIFO => "FIFO",
        S_IFSOCK => "socket",
        _ => "special file",
    }
}

/// Open the target for writing (O_RDWR if verify). With --force, only on
/// EACCES: pin with O_PATH, add minimal write bit via fchmodat2
/// (AT_EMPTY_PATH) or /proc/self/fd chmod, then reopen through the
/// parent dirfd and verify identity. Returns (fd, original_mode_if_chmodded).
fn open_target(
    o: &Opts,
    dirfd: i32,
    leaf: &[u8],
    follow: bool,
    want: &Stat,
) -> Result<(i32, Option<u32>), String> {
    let c = cstring(leaf).ok_or_else(|| "invalid file name".to_string())?;
    let access = if o.verify { O_RDWR } else { O_WRONLY };
    let mut flags = access | O_CLOEXEC | O_NONBLOCK;
    if !follow {
        flags |= O_NOFOLLOW;
    }
    let fd = unsafe { openat(dirfd, c.as_ptr(), flags) };
    if fd >= 0 {
        return Ok((fd, None));
    }
    let e = errno();
    if e != 13 || !o.force {
        // EACCES=13
        return Err(format!("failed to open for writing: {}", err_str(e)));
    }
    // --force path: pin the inode without needing permissions.
    let pin = unsafe { openat(dirfd, c.as_ptr(), O_PATH | O_CLOEXEC | if follow { 0 } else { O_NOFOLLOW }) };
    if pin < 0 {
        return Err(format!("failed to open for writing: {}", err_str(errno())));
    }
    let pst = match stat_fd(pin) {
        Ok(s) => s,
        Err(e) => {
            unsafe { close(pin) };
            return Err(format!("failed to stat: {}", err_str(e)));
        }
    };
    if pst.dev != want.dev || pst.ino != want.ino {
        unsafe { close(pin) };
        return Err("file changed while opening; refusing to chmod a different file".to_string());
    }
    let orig_mode = pst.mode & 0o7777;
    let (euid, egid) = unsafe { (geteuid(), getegid()) };
    let add: u32 = if euid == 0 || euid == pst.uid {
        if o.verify { 0o600 } else { 0o200 }
    } else if egid == pst.gid {
        if o.verify { 0o060 } else { 0o020 }
    } else {
        unsafe { close(pin) };
        return Err(
            "cannot --force: file is owned by another user/group; refusing to make it world-writable"
                .to_string(),
        );
    };
    let new_mode = orig_mode | add;
    // fchmodat2(AT_EMPTY_PATH) on the pinned descriptor; fall back to
    // chmod on /proc/self/fd/N (acts on the pinned inode).
    let empty = [0u8; 1];
    let mut rc = unsafe { syscall(452, pin, empty.as_ptr(), new_mode, AT_EMPTY_PATH) as i32 }; // SYS_fchmodat2
    if rc != 0 {
        let proc_path = format!("/proc/self/fd/{}\0", pin);
        rc = unsafe { chmod(proc_path.as_ptr(), new_mode) };
    }
    if rc != 0 {
        let e = errno();
        unsafe { close(pin) };
        return Err(format!("--force: cannot change permissions: {}", err_str(e)));
    }
    let fd = unsafe { openat(dirfd, c.as_ptr(), flags) };
    let e2 = errno();
    if fd < 0 {
        // restore the mode we changed, via the pinned descriptor
        let empty = [0u8; 1];
        let mut rc = unsafe { syscall(452, pin, empty.as_ptr(), orig_mode, AT_EMPTY_PATH) as i32 };
        if rc != 0 {
            let proc_path = format!("/proc/self/fd/{}\0", pin);
            rc = unsafe { chmod(proc_path.as_ptr(), orig_mode) };
        }
        unsafe { close(pin) };
        return Err(format!(
            "failed to open for writing after --force chmod: {}{}",
            err_str(e2),
            if rc != 0 { "; also could not restore original mode" } else { "" }
        ));
    }
    unsafe { close(pin) };
    match stat_fd(fd) {
        Ok(s) if s.dev == want.dev && s.ino == want.ino => Ok((fd, Some(orig_mode))),
        _ => {
            let _ = restore_mode(fd, Some(orig_mode));
            unsafe { close(fd) };
            Err("file changed while opening; refusing to shred a different file".to_string())
        }
    }
}

fn write_pass(
    ctx: &mut Ctx,
    fd: i32,
    pass: Pass,
    total: u64,
    name: &[u8],
    hash: Option<&mut Hash>,
) -> Result<(), String> {
    let mut buf = vec![0u8; BUF];
    let mut off: u64 = 0;
    let mut hash = hash;
    while off < total {
        if INTERRUPTED.load(Ordering::SeqCst) {
            return Err("interrupted".to_string());
        }
        let chunk = ((total - off) as usize).min(BUF);
        match pass {
            Pass::Random => ctx.src.fill(&mut buf[..chunk])?,
            Pass::Zero => buf[..chunk].fill(0),
            Pass::Pattern(p) => {
                for k in 0..chunk {
                    buf[k] = p[((off as usize + k) % 3) as usize];
                }
            }
        }
        if let Some(h) = hash.as_deref_mut() {
            h.update(&buf[..chunk]);
        }
        let mut done = 0usize;
        while done < chunk {
            let r = unsafe {
                pwrite(fd, buf[done..chunk].as_ptr(), chunk - done, (off as usize + done) as i64)
            };
            if r < 0 {
                let e = errno();
                if e == 4 {
                    continue;
                }
                return Err(format!("{}: write failed at offset {}: {}", escape_name(name), off as usize + done, err_str(e)));
            }
            if r == 0 {
                return Err(format!("{}: write returned zero bytes", escape_name(name)));
            }
            done += r as usize;
        }
        off += chunk as u64;
    }
    Ok(())
}

fn sync_fd(fd: i32, is_char_device: bool, name: &[u8]) -> Result<(), String> {
    if unsafe { fsync(fd) } != 0 {
        let e = errno();
        if is_char_device && (e == 22 || e == 30) {
            // EINVAL/EROFS on e.g. /dev/null: nothing to sync; declared.
            return Ok(());
        }
        return Err(format!("{}: fsync failed: {}", escape_name(name), err_str(e)));
    }
    Ok(())
}

/// fsync a directory anchored at an O_PATH dirfd: reopen "." read-only
/// for the sync. If the directory is execute-only that reopen fails;
/// then durability of the rename is not guaranteed — report it as a
/// warning string instead of failing the removal.
fn sync_dir(dirfd: i32) -> Option<String> {
    let dot = b".\0";
    let fd = unsafe { openat(dirfd, dot.as_ptr(), O_RDONLY | O_DIRECTORY | O_CLOEXEC) };
    if fd < 0 {
        return Some(format!(
            "directory sync unavailable ({}); rename durability not guaranteed",
            err_str(errno())
        ));
    }
    let r = unsafe { fsync(fd) };
    let e = errno();
    unsafe { close(fd) };
    if r != 0 {
        return Some(format!("directory fsync failed: {}", err_str(e)));
    }
    None
}

fn verify_readback(fd: i32, total: u64, expect: &Hash, name: &[u8]) -> Result<(), String> {
    // Best effort: drop page cache so the read is closer to the device.
    unsafe { posix_fadvise(fd, 0, 0, POSIX_FADV_DONTNEED) };
    let mut buf = vec![0u8; BUF];
    let mut h = Hash::new();
    let mut off: u64 = 0;
    while off < total {
        if INTERRUPTED.load(Ordering::SeqCst) {
            return Err("interrupted during verify-readback".to_string());
        }
        let chunk = ((total - off) as usize).min(BUF);
        let mut done = 0usize;
        while done < chunk {
            let r = unsafe {
                pread(fd, buf[done..chunk].as_mut_ptr(), chunk - done, (off as usize + done) as i64)
            };
            if r < 0 {
                let e = errno();
                if e == 4 {
                    continue;
                }
                return Err(format!("{}: verify-readback read failed: {}", escape_name(name), err_str(e)));
            }
            if r == 0 {
                return Err(format!(
                    "{}: verify-readback hit end of file at {} of {} bytes (file shrank?)",
                    escape_name(name), off as usize + done, total
                ));
            }
            done += r as usize;
        }
        h.update(&buf[..chunk]);
        off += chunk as u64;
    }
    if h.a != expect.a || h.b != expect.b {
        return Err(format!(
            "{}: verify-readback MISMATCH: content read back differs from the final pass; not removing",
            escape_name(name)
        ));
    }
    Ok(())
}

/// Remove the name anchored at dirfd: quarantine via renameat2
/// NOREPLACE to a random name, verify identity, optional zero-name
/// wipe steps (NOREPLACE, collisions skipped), unlink, dir fsync.
/// On failure returns (message, current_name).
fn remove_name(
    o: &Opts,
    dirfd: i32,
    leaf: &[u8],
    want_dev: u64,
    want_ino: u64,
    how: RemoveHow,
    display: &[u8],
) -> Result<(), (String, String)> {
    // identity check immediately before quarantine
    match stat_at(dirfd, leaf, false) {
        Ok(s) if s.dev == want_dev && s.ino == want_ino => {}
        Ok(_) => {
            return Err((
                "file was replaced since opening; refusing to remove a different file".to_string(),
                escape_name(leaf),
            ))
        }
        Err(e) => return Err((format!("cannot stat before removal: {}", err_str(e)), escape_name(leaf))),
    }
    let mut rng = RandomSource { fd: -1, name: String::new() };
    let mut current: Vec<u8> = leaf.to_vec();
    // quarantine rename (all modes: narrows the swap race and gives a
    // name an attacker cannot predict)
    let mut quarantined = false;
    for _ in 0..16 {
        let mut rb = [0u8; 16];
        if rng.fill(&mut rb).is_err() {
            break;
        }
        let qname = format!(".shred-quarantine-{}", rb.iter().map(|b| format!("{:02x}", b)).collect::<String>());
        let (c_old, c_new) = (cstring(&current).unwrap(), cstring(qname.as_bytes()).unwrap());
        let r = unsafe { renameat2(dirfd, c_old.as_ptr(), dirfd, c_new.as_ptr(), RENAME_NOREPLACE) };
        if r == 0 {
            verbose(o, display, &format!("quarantined as {}", qname));
            current = qname.into_bytes();
            quarantined = true;
            break;
        }
        if errno() != 17 {
            break; // not EEXIST
        }
    }
    if !quarantined {
        return Err((
            format!("cannot quarantine name for safe removal: {}", err_str(errno())),
            escape_name(&current),
        ));
    }
    // verify quarantined identity
    match stat_at(dirfd, &current, false) {
        Ok(s) if s.dev == want_dev && s.ino == want_ino => {}
        _ => {
            // try to put it back without replacing anything
            let (c_cur, c_orig) = (cstring(&current).unwrap(), cstring(leaf).unwrap());
            unsafe { renameat2(dirfd, c_cur.as_ptr(), dirfd, c_orig.as_ptr(), RENAME_NOREPLACE) };
            return Err((
                "quarantined name is not the shredded file; refusing to remove it".to_string(),
                escape_name(&current),
            ));
        }
    }
    if how != RemoveHow::Unlink {
        // zero-name wipe: decreasing lengths, NOREPLACE, skip collisions
        let mut wiped = false;
        let mut len = leaf.len().max(1);
        loop {
            let zname = vec![b'0'; len];
            if zname != current {
                let (c_cur, c_z) = (cstring(&current).unwrap(), cstring(&zname).unwrap());
                let r = unsafe { renameat2(dirfd, c_cur.as_ptr(), dirfd, c_z.as_ptr(), RENAME_NOREPLACE) };
                if r == 0 {
                    verbose(o, &current, &format!("renamed to {}", escape_name(&zname)));
                    current = zname;
                    wiped = true;
                    if how == RemoveHow::Wipesync {
                        if let Some(w) = sync_dir(dirfd) {
                            eprintln!("shred-rust: warning: {}", w);
                        }
                    }
                } else if errno() != 17 {
                    return Err((
                        format!("rename during wipe failed: {}", err_str(errno())),
                        escape_name(&current),
                    ));
                }
                // EEXIST: a foreign file owns that zero name; never
                // replace it — skip to a shorter length.
            }
            if len == 1 {
                break;
            }
            len -= 1;
            if INTERRUPTED.load(Ordering::SeqCst) {
                return Err((
                    "interrupted during name wipe; file not removed".to_string(),
                    escape_name(&current),
                ));
            }
        }
        if !wiped {
            eprintln!(
                "shred-rust: {}: warning: every zero name was occupied by a foreign file; name wipe skipped (foreign files untouched)",
                escape_name(display)
            );
        }
    }
    // final identity check, then unlink
    match stat_at(dirfd, &current, false) {
        Ok(s) if s.dev == want_dev && s.ino == want_ino => {}
        _ => {
            return Err((
                "name changed identity before unlink; refusing to remove".to_string(),
                escape_name(&current),
            ))
        }
    }
    let c_cur = cstring(&current).unwrap();
    if unsafe { unlinkat(dirfd, c_cur.as_ptr(), 0) } != 0 {
        return Err((format!("unlink failed: {}", err_str(errno())), escape_name(&current)));
    }
    if let Some(w) = sync_dir(dirfd) {
        eprintln!("shred-rust: warning: removed, but {}", w);
    }
    verbose(o, display, "removed");
    Ok(())
}

// ---------- one target ----------

fn process(ctx: &mut Ctx, path: &OsString) -> Report {
    let o = ctx.o;
    let mut rep = Report::new(path);
    let bytes = path.as_bytes();
    let fail = |rep: &mut Report, msg: String| {
        rep.error = Some(msg);
    };

    // stdout target
    if bytes == b"-" {
        return process_stdout(ctx, rep);
    }

    if bytes.is_empty() {
        fail(&mut rep, "empty file name".to_string());
        return rep;
    }
    let trailing_slash = bytes.len() > 1 && bytes[bytes.len() - 1] == b'/';
    let (parent, leaf) = split_path(bytes);
    if leaf.is_empty() || leaf == b"." || leaf == b".." {
        fail(&mut rep, "refusing to shred '.' or '..'".to_string());
        return rep;
    }
    let dirfd = match open_parent(&parent) {
        Ok(fd) => fd,
        Err(e) => {
            fail(&mut rep, format!("failed to open parent directory: {}", err_str(e)));
            return rep;
        }
    };
    let lst = match stat_at(dirfd, &leaf, false) {
        Ok(s) => s,
        Err(e) => {
            unsafe { close(dirfd) };
            fail(&mut rep, format!("failed to open for writing: {}", err_str(e)));
            return rep;
        }
    };
    let is_link = lst.mode & S_IFMT == S_IFLNK;
    if is_link && !o.follow_symlinks {
        unsafe { close(dirfd) };
        fail(
            &mut rep,
            "symbolic link refused by default (GNU shred would follow it); use --follow-symlinks to shred the target content, removal then removes the link".to_string(),
        );
        return rep;
    }
    let st = if is_link {
        match stat_at(dirfd, &leaf, true) {
            Ok(s) => s,
            Err(e) => {
                unsafe { close(dirfd) };
                fail(&mut rep, format!("cannot stat symlink target: {}", err_str(e)));
                return rep;
            }
        }
    } else {
        lst
    };
    rep.nlink = st.nlink;
    let kind = st.mode & S_IFMT;
    if trailing_slash && kind != S_IFDIR {
        unsafe { close(dirfd) };
        fail(&mut rep, format!("trailing slash on a {}: not a directory", kind_name(st.mode)));
        return rep;
    }
    if let Some((sdev, sino)) = ctx.src_id {
        if st.dev == sdev && st.ino == sino {
            unsafe { close(dirfd) };
            fail(&mut rep, "--random-source is the same file as this target; refusing".to_string());
            return rep;
        }
    }
    let is_device = kind == S_IFBLK || kind == S_IFCHR;

    // classification refusals, before touching anything
    let refusal: Option<String> = match kind {
        S_IFREG => None,
        S_IFDIR => Some("is a directory; refusing".to_string()),
        S_IFIFO => Some("is a FIFO; refusing (writing would send data to a reader, not erase it)".to_string()),
        S_IFSOCK => Some("is a socket; refusing".to_string()),
        S_IFBLK | S_IFCHR => {
            if o.remove.is_some() && !o.allow_remove_device_node {
                Some(format!(
                    "is a {}; refusing to remove a device node (use --allow-remove-device-node to override, decided before any writing)",
                    kind_name(st.mode)
                ))
            } else if !o.allow_device {
                Some(format!(
                    "is a {}; refusing by default (GNU shred would write to it, and without --size a character device never ends); use --allow-device to override",
                    kind_name(st.mode)
                ))
            } else if kind == S_IFCHR && o.size.is_none() {
                Some("character device requires an explicit --size".to_string())
            } else {
                None
            }
        }
        _ => Some(format!("is a {}; refusing", kind_name(st.mode))),
    };
    if let Some(msg) = refusal {
        unsafe { close(dirfd) };
        fail(&mut rep, msg);
        return rep;
    }
    if is_link {
        warn(o, &mut rep, "following symlink: content target will be overwritten; removal removes the link name and truncates the target to zero".to_string());
    }
    if st.nlink > 1 && kind == S_IFREG {
        warn(
            o,
            &mut rep,
            format!(
                "file has {} hard links: overwriting affects every name{}",
                st.nlink,
                if o.remove.is_some() { ", and removal truncates the file to zero, so every other name becomes empty too" } else { "" }
            ),
        );
    }
    if ctx.seen.contains(&(st.dev, st.ino)) && kind == S_IFREG {
        // Content already shredded successfully via another name.
        if o.remove.is_none() {
            unsafe { close(dirfd) };
            warn(o, &mut rep, "same file (dev/ino) already shredded in this run; skipping duplicate".to_string());
            rep.ok = true;
            return rep;
        }
        if o.dry_run {
            unsafe { close(dirfd) };
            rep.ok = true;
            rep.passes = o.iterations + if o.zero { 1 } else { 0 };
            if !o.json {
                write_out(&format!("dry-run: would remove duplicate name {} (content already shredded via another name) — plan only\n", escape_name(bytes)));
            }
            return rep;
        }
        warn(o, &mut rep, "same file (dev/ino) already shredded in this run; removing this name without re-shredding".to_string());
        let (want_dev, want_ino) = if is_link { (lst.dev, lst.ino) } else { (st.dev, st.ino) };
        match remove_name(o, dirfd, &leaf, want_dev, want_ino, o.remove.unwrap(), bytes) {
            Ok(()) => {
                rep.removed = true;
                rep.ok = true;
            }
            Err((msg, current)) => {
                rep.current_name = Some(current);
                fail(&mut rep, msg);
            }
        }
        unsafe { close(dirfd) };
        return rep;
    }

    // size determination
    let file_size: u64 = if kind == S_IFREG {
        st.size.max(0) as u64
    } else {
        0
    };
    let total: u64 = match o.size {
        Some(s) => s,
        None => {
            if kind == S_IFBLK {
                // filled after open via ioctl
                u64::MAX
            } else if o.exact || file_size == 0 {
                file_size
            } else {
                let blk = if st.blksize > 0 { st.blksize as u64 } else { 4096 };
                file_size.div_ceil(blk) * blk
            }
        }
    };
    if o.remove.is_some()
        && kind == S_IFREG
        && o.size.is_some()
        && total < file_size
        && !o.allow_partial_remove
    {
        unsafe { close(dirfd) };
        fail(
            &mut rep,
            format!(
                "--size {} is smaller than the file ({} bytes): the tail would remain, so refusing to remove (use --allow-partial-remove to override)",
                total, file_size
            ),
        );
        return rep;
    }
    if kind == S_IFREG && file_size > 0 && (st.blocks.max(0) as u64) * 512 < file_size / 2 && total >= file_size {
        warn(o, &mut rep, "file is sparse: overwriting will allocate real disk space and may fill the filesystem".to_string());
    }

    if o.remove.is_some() && !o.dry_run {
        // Fail before touching content if the name cannot be removed:
        // parent must be writable+executable, and sticky-bit ownership
        // must allow unlinking this file.
        let dot = b".\0";
        if unsafe { faccessat(dirfd, dot.as_ptr(), 2 | 1, 0x200) } != 0 {
            // W_OK|X_OK, AT_EACCESS
            let e = errno();
            unsafe { close(dirfd) };
            fail(&mut rep, format!("parent directory is not writable, so the name could not be removed; refusing before shredding (rerun without --remove to shred only): {}", err_str(e)));
            return rep;
        }
        if let Ok(pst) = stat_fd(dirfd) {
            let euid = unsafe { geteuid() };
            if pst.mode & 0o1000 != 0 && euid != 0 && euid != lst.uid && euid != pst.uid {
                unsafe { close(dirfd) };
                fail(&mut rep, "sticky-bit parent directory owned by another user: this name cannot be removed; refusing before shredding".to_string());
                return rep;
            }
        }
    }

    if o.dry_run {
        unsafe { close(dirfd) };
        rep.ok = true;
        rep.bytes = if total == u64::MAX { 0 } else { total };
        if total == u64::MAX {
            warn(o, &mut rep, "block device size is not probed in dry-run; bytes reported as 0".to_string());
        }
        rep.passes = o.iterations + if o.zero { 1 } else { 0 };
        if !o.json {
            write_out(&format!(
                "dry-run: would shred {} ({}; {} bytes, {} pass(es){}{}) — plan only, nothing was touched and success is not guaranteed\n",
                escape_name(bytes),
                kind_name(st.mode),
                if total == u64::MAX { "device size".to_string() } else { total.to_string() },
                rep.passes,
                if o.remove.is_some() { ", then remove the name" } else { "" },
                if o.verify { ", with verify-readback" } else { "" }
            ));
        }
        return rep;
    }

    // open (orig_mode is always recorded so setuid/setgid bits the
    // kernel strips on write can be restored when not removing)
    let (fd, chmodded_from) = match open_target(o, dirfd, &leaf, is_link, &st) {
        Ok(v) => v,
        Err(msg) => {
            unsafe { close(dirfd) };
            fail(&mut rep, msg);
            return rep;
        }
    };
    let fst = match stat_fd(fd) {
        Ok(s) => s,
        Err(e) => {
            unsafe { close(fd); close(dirfd) };
            fail(&mut rep, format!("cannot stat opened file: {}", err_str(e)));
            return rep;
        }
    };
    if fst.dev != st.dev || fst.ino != st.ino {
        unsafe { close(fd); close(dirfd) };
        fail(&mut rep, "file changed while opening; refusing to shred a different file".to_string());
        return rep;
    }

    let mut total = total;
    if kind == S_IFBLK && o.size.is_none() {
        let mut sz: u64 = 0;
        let r = unsafe { ioctl(fd, BLKGETSIZE64, &mut sz as *mut u64) };
        if r != 0 || sz == 0 {
            unsafe { close(fd); close(dirfd) };
            fail(&mut rep, format!("cannot determine block device size (BLKGETSIZE64): {}", err_str(errno())));
            return rep;
        }
        total = sz;
    }
    if kind == S_IFBLK && o.size.is_some() {
        let mut sz: u64 = 0;
        if unsafe { ioctl(fd, BLKGETSIZE64, &mut sz as *mut u64) } == 0 && sz > 0 && total > sz {
            unsafe { close(fd); close(dirfd) };
            fail(&mut rep, format!("--size {} exceeds block device size {}", total, sz));
            return rep;
        }
    }

    let restore_from = Some(chmodded_from.unwrap_or(st.mode & 0o7777));
    let result = shred_open(ctx, &mut rep, fd, total, bytes, kind == S_IFCHR);
    if let Err(msg) = result {
        let rerr = restore_mode(fd, restore_from);
        unsafe { close(fd); close(dirfd) };
        fail(&mut rep, match rerr { Some(e) => format!("{}; also {}", msg, e), None => msg });
        return rep;
    }
    ctx.seen.push((st.dev, st.ino));

    // growth check whether or not removing: an appended tail was not
    // shredded and must not be reported as success
    if kind == S_IFREG {
        if let Ok(now) = stat_fd(fd) {
            if (now.size.max(0) as u64) > file_size.max(total) {
                rep.verified = if o.verify { Some(false) } else { rep.verified };
                let rerr = restore_mode(fd, restore_from);
                unsafe { close(fd); close(dirfd) };
                fail(
                    &mut rep,
                    format!(
                        "file grew during shredding ({} -> {} bytes; another writer?): the appended tail was NOT shredded{}",
                        file_size,
                        now.size,
                        match rerr { Some(e) => format!("; also {}", e), None => String::new() }
                    ),
                );
                return rep;
            }
        }
    }

    if o.remove.is_some() {
        // deallocate before removing the name
        if kind == S_IFREG {
            if unsafe { ftruncate(fd, 0) } != 0 {
                let e = errno();
                let rerr = restore_mode(fd, restore_from);
                unsafe { close(fd); close(dirfd) };
                fail(&mut rep, format!("cannot truncate before removal: {}{}", err_str(e), match rerr { Some(x) => format!("; also {}", x), None => String::new() }));
                return rep;
            }
            if let Err(msg) = sync_fd(fd, false, bytes) {
                let _ = restore_mode(fd, restore_from);
                unsafe { close(fd); close(dirfd) };
                fail(&mut rep, msg);
                return rep;
            }
        }
        // removal identity: the link itself if symlink, else the file
        let (want_dev, want_ino) = if is_link { (lst.dev, lst.ino) } else { (st.dev, st.ino) };
        match remove_name(o, dirfd, &leaf, want_dev, want_ino, o.remove.unwrap(), bytes) {
            Ok(()) => {
                rep.removed = true;
            }
            Err((msg, current)) => {
                rep.current_name = Some(current);
                let rerr = restore_mode(fd, restore_from);
                unsafe { close(fd); close(dirfd) };
                fail(&mut rep, match rerr { Some(e) => format!("{}; also {}", msg, e), None => msg });
                return rep;
            }
        }
    } else if let Some(e) = restore_mode(fd, restore_from) {
        unsafe { close(fd); close(dirfd) };
        fail(&mut rep, e);
        return rep;
    }
    unsafe { close(fd); close(dirfd) };
    rep.ok = true;
    rep.bytes = total;
    rep
}

fn restore_mode(fd: i32, from: Option<u32>) -> Option<String> {
    if let Some(mode) = from {
        // Only touch the mode if it actually changed (force chmod or
        // the kernel stripping setuid/setgid on write).
        if let Ok(cur) = stat_fd(fd) {
            if cur.mode & 0o7777 != mode {
                if unsafe { fchmod(fd, mode) } != 0 {
                    return Some(format!(
                        "could not restore original mode {:04o}: {}",
                        mode,
                        err_str(errno())
                    ));
                }
            }
        }
    }
    None
}

/// Run passes (+ optional verify) on an open fd. No removal here.
fn shred_open(
    ctx: &mut Ctx,
    rep: &mut Report,
    fd: i32,
    total: u64,
    name: &[u8],
    is_char_device: bool,
) -> Result<(), String> {
    let o = ctx.o;
    let passes = schedule(o.iterations, o.zero, &mut ctx.src)?;
    rep.bytes = total;
    rep.passes = 0; // completed passes
    if total == 0 {
        if o.verbose {
            verbose(o, name, "empty: no passes needed");
        }
        if o.verify {
            rep.verified = Some(true);
        }
        return Ok(());
    }
    let npass = passes.len();
    for (idx, pass) in passes.iter().enumerate() {
        if INTERRUPTED.load(Ordering::SeqCst) {
            return Err("interrupted; file left in place, not removed".to_string());
        }
        verbose(o, name, &format!("pass {}/{} ({})...", idx + 1, npass, pass.label()));
        let mut hash = Hash::new();
        let want_hash = o.verify && idx + 1 == npass;
        write_pass(ctx, fd, *pass, total, name, if want_hash { Some(&mut hash) } else { None })?;
        sync_fd(fd, is_char_device, name)?;
        rep.passes = (idx + 1) as u64;
        if want_hash {
            if let Err(e) = verify_readback(fd, total, &hash, name) {
                rep.verified = Some(false);
                return Err(e);
            }
            rep.verified = Some(true);
            verbose(o, name, "verify-readback ok (logical content only; not proof of physical erasure)");
        }
    }
    Ok(())
}

fn process_stdout(ctx: &mut Ctx, mut rep: Report) -> Report {
    let o = ctx.o;
    if unsafe { isatty(1) } == 1 {
        rep.error = Some("stdout is a terminal; refusing to write shred data to it".to_string());
        return rep;
    }
    let st = match stat_fd(1) {
        Ok(s) => s,
        Err(e) => {
            rep.error = Some(format!("cannot stat stdout: {}", err_str(e)));
            return rep;
        }
    };
    let fl = unsafe { fcntl(1, 3) }; // F_GETFL
    if fl >= 0 && fl & 0o2000 != 0 {
        rep.error = Some(
            "stdout is opened O_APPEND: pwrite would append instead of overwriting, leaving the original content intact; refusing (GNU shred refuses too)"
                .to_string(),
        );
        return rep;
    }
    let kind = st.mode & S_IFMT;
    rep.nlink = st.nlink;
    if o.remove.is_some() {
        rep.error = Some("--remove does not apply to stdout ('-')".to_string());
        return rep;
    }
    let total: u64 = match kind {
        S_IFREG => match o.size {
            Some(s) => s,
            None => {
                let fs = st.size.max(0) as u64;
                if o.exact || fs == 0 {
                    fs
                } else {
                    let blk = if st.blksize > 0 { st.blksize as u64 } else { 4096 };
                    fs.div_ceil(blk) * blk
                }
            }
        },
        S_IFCHR | S_IFBLK => {
            if !o.allow_device {
                rep.error = Some(format!(
                    "stdout is a {}; refusing without --allow-device",
                    kind_name(st.mode)
                ));
                return rep;
            }
            match o.size {
                Some(s) => s,
                None => {
                    rep.error = Some("stdout device requires an explicit --size".to_string());
                    return rep;
                }
            }
        }
        _ => {
            rep.error = Some(format!(
                "stdout is a {}; invalid file type for shredding (GNU shred refuses pipes too)",
                kind_name(st.mode)
            ));
            return rep;
        }
    };
    if o.dry_run {
        rep.ok = true;
        rep.bytes = total;
        rep.passes = o.iterations + if o.zero { 1 } else { 0 };
        if !o.json {
            eprintln!("dry-run: would shred stdout ({} bytes, {} pass(es)) — plan only", total, rep.passes);
        }
        return rep;
    }
    if o.verify && kind == S_IFREG {
        // stdout may be write-only; verify needs reads. Try pread probe.
        let mut b = [0u8; 1];
        if total > 0 && unsafe { pread(1, b.as_mut_ptr(), 1, 0) } < 0 && errno() == 9 {
            rep.error = Some(
                "--verify-readback needs a readable stdout; this one is write-only, failing before shredding"
                    .to_string(),
            );
            return rep;
        }
    }
    match shred_open(ctx, &mut rep, 1, total, b"-", kind == S_IFCHR) {
        Ok(()) => {
            if kind == S_IFREG {
                if let Ok(now) = stat_fd(1) {
                    let orig = st.size.max(0) as u64;
                    if (now.size.max(0) as u64) > orig.max(total) {
                        rep.verified = if o.verify { Some(false) } else { rep.verified };
                        rep.error = Some(format!(
                            "stdout file grew during shredding ({} -> {} bytes): the appended tail was NOT shredded",
                            orig, now.size
                        ));
                        return rep;
                    }
                }
            }
            rep.ok = true;
            rep.bytes = total;
        }
        Err(msg) => rep.error = Some(msg),
    }
    rep
}

// ---------- main ----------

fn main() {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let o = match parse_args(&args) {
        ParseResult::Run(o) => o,
        ParseResult::Exit(code) => std::process::exit(code),
    };
    unsafe {
        signal(2, on_signal as *const () as usize); // SIGINT
        signal(15, on_signal as *const () as usize); // SIGTERM
        signal(13, 1); // SIGPIPE ignore: report write errors, don't die
        signal(25, 1); // SIGXFSZ ignore: pwrite returns EFBIG instead
    }

    // open random source first; identity-check against every target
    // before shredding anything.
    let mut src = RandomSource { fd: -1, name: String::new() };
    let mut src_id: Option<(u64, u64)> = None;
    let mut src_size: Option<u64> = None;
    if let Some(rs) = &o.random_source {
        let c = match cstring(rs.as_bytes()) {
            Some(c) => c,
            None => {
                eprintln!("shred-rust: invalid --random-source name");
                std::process::exit(1);
            }
        };
        let fd = unsafe { openat(AT_FDCWD, c.as_ptr(), O_RDONLY | O_CLOEXEC | O_NONBLOCK) };
        if fd < 0 {
            eprintln!(
                "shred-rust: {}: {}",
                escape_name(rs.as_bytes()),
                err_str(errno())
            );
            std::process::exit(1);
        }
        match stat_fd(fd) {
            Ok(s) => {
                let kind = s.mode & S_IFMT;
                if kind == S_IFCHR && s.rdev == 0x105 {
                    eprintln!("shred-rust: warning: --random-source is /dev/zero: passes will be predictable zeros");
                }
                if kind != S_IFREG && kind != S_IFCHR {
                    eprintln!(
                        "shred-rust: {}: random source must be a regular file or character device (e.g. /dev/urandom), not a {}",
                        escape_name(rs.as_bytes()),
                        kind_name(s.mode)
                    );
                    std::process::exit(1);
                }
                src_id = Some((s.dev, s.ino));
                if kind == S_IFREG {
                    src_size = Some(s.size.max(0) as u64);
                }
            }
            Err(e) => {
                eprintln!("shred-rust: {}: {}", escape_name(rs.as_bytes()), err_str(e));
                std::process::exit(1);
            }
        }
        // clear O_NONBLOCK so /dev/random blocks instead of EAGAIN
        let fl = unsafe { fcntl(fd, 3) };
        if fl >= 0 {
            unsafe { fcntl(fd, 4, fl & !O_NONBLOCK) };
        }
        src = RandomSource { fd, name: escape_name(rs.as_bytes()) };
    }
    if let Some((sdev, sino)) = src_id {
        for f in &o.files {
            if f.as_bytes() == b"-" {
                if let Ok(s) = stat_fd(1) {
                    if s.dev == sdev && s.ino == sino {
                        eprintln!("shred-rust: --random-source is the same file as a target (stdout); refusing");
                        std::process::exit(1);
                    }
                }
                continue;
            }
            let (parent, leaf) = split_path(f.as_bytes());
            if let Ok(dirfd) = open_parent(&parent) {
                for follow in [false, true] {
                    if let Ok(s) = stat_at(dirfd, &leaf, follow) {
                        if s.dev == sdev && s.ino == sino {
                            eprintln!(
                                "shred-rust: --random-source is the same file as target {}; refusing before touching anything",
                                escape_name(f.as_bytes())
                            );
                            std::process::exit(1);
                        }
                    }
                }
                unsafe { close(dirfd) };
            }
        }
    }

    // Preflight: a regular-file random source must cover every random
    // pass of every regular target, so a short source fails before the
    // first file is touched instead of halfway through the batch.
    if let Some(avail) = src_size {
        if !o.dry_run {
            let mut needed: u128 = 64; // pattern shuffle draws
            let mut estimable = true;
            for f in &o.files {
                if f.as_bytes() == b"-" {
                    estimable = false;
                    break;
                }
                let (parent, leaf) = split_path(f.as_bytes());
                let st = open_parent(&parent).ok().and_then(|dirfd| {
                    let r = stat_at(dirfd, &leaf, true).ok();
                    unsafe { close(dirfd) };
                    r
                });
                match st {
                    Some(st) if st.mode & S_IFMT == S_IFREG => {
                        let fs = st.size.max(0) as u64;
                        let total = match o.size {
                            Some(v) => v,
                            None => {
                                if o.exact || fs == 0 {
                                    fs
                                } else {
                                    let blk = if st.blksize > 0 { st.blksize as u64 } else { 4096 };
                                    fs.div_ceil(blk) * blk
                                }
                            }
                        };
                        needed += o.iterations as u128 * total as u128;
                    }
                    _ => {
                        estimable = false;
                        break;
                    }
                }
            }
            if estimable && (avail as u128) < needed {
                eprintln!(
                    "shred-rust: --random-source has {} bytes but up to {} are needed for {} file(s); refusing before touching anything",
                    avail,
                    needed,
                    o.files.len()
                );
                std::process::exit(1);
            }
        }
    }

    if !o.json && !o.dry_run {
        eprintln!(
            "{}",
            if o.arabic {
                "shred-rust: كتابة فوق المحتوى المنطقي فقط؛ على SSD/CoW/اللقطات قد تبقى نسخ فيزيائية."
            } else {
                "shred-rust: logical overwrite only; on SSD/CoW/snapshots physical copies may remain."
            }
        );
    }

    let mut ctx = Ctx { o: &o, src, src_id, seen: Vec::new() };
    let mut reports: Vec<Report> = Vec::new();
    let mut any_fail = false;
    for f in &o.files {
        if INTERRUPTED.load(Ordering::SeqCst) {
            any_fail = true;
            let mut rep = Report::new(f);
            rep.error = Some("interrupted before processing".to_string());
            reports.push(rep);
            continue;
        }
        let rep = process(&mut ctx, f);
        if !rep.ok {
            any_fail = true;
            if !o.json {
                eprintln!(
                    "shred-rust: {}: {}",
                    escape_name(rep.name.as_bytes()),
                    rep.error.clone().unwrap_or_default()
                );
                if let Some(cur) = &rep.current_name {
                    eprintln!("shred-rust: {}: current name is {}", escape_name(rep.name.as_bytes()), cur);
                }
            }
        }
        reports.push(rep);
    }
    if ctx.src.fd >= 0 {
        unsafe { close(ctx.src.fd) };
    }

    if o.json {
        let mut out = String::from("{\"tool\":\"shred-rust\",\"version\":\"");
        out.push_str(VERSION);
        out.push_str("\",\"claim\":\"logical overwrite only; not physical erasure on SSD/CoW/snapshots\",\"dry_run\":");
        out.push_str(if o.dry_run { "true" } else { "false" });
        out.push_str(",\"files\":[");
        for (i, r) in reports.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            let raw_ok = std::str::from_utf8(r.name.as_bytes())
                .map(|t| !t.chars().any(|c| is_bidi_or_control(c as u32)))
                .unwrap_or(false);
            let (name_field, name_escaped) = if raw_ok {
                (json_escape(std::str::from_utf8(r.name.as_bytes()).unwrap()), false)
            } else {
                (json_escape(&escape_name(r.name.as_bytes())), true)
            };
            out.push_str(&format!(
                "{{\"name\":\"{}\",\"name_escaped\":{},\"name_b64\":\"{}\",\"ok\":{},\"bytes\":{},\"passes\":{},\"removed\":{},\"verified\":{},\"nlink\":{},\"warnings\":[{}],\"error\":{},\"current_name\":{}}}",
                name_field,
                name_escaped,
                b64(r.name.as_bytes()),
                r.ok,
                r.bytes,
                r.passes,
                r.removed,
                match r.verified { Some(true) => "true", Some(false) => "false", None => "null" },
                r.nlink,
                r.warnings.iter().map(|w| format!("\"{}\"", json_escape(w))).collect::<Vec<_>>().join(","),
                match &r.error { Some(e) => format!("\"{}\"", json_escape(e)), None => "null".to_string() },
                match &r.current_name { Some(c) => format!("\"{}\"", json_escape(c)), None => "null".to_string() },
            ));
        }
        out.push_str("]}");
        write_out(&format!("{}\n", out));
    }
    if INTERRUPTED.load(Ordering::SeqCst) {
        std::process::exit(130);
    }
    std::process::exit(if any_fail { 1 } else { 0 });
}
