//! CLI integration coverage for `anyprof rec -- <COMMAND>` and `anyprof rec -n <NAME>`.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

static LIVE_LOCK: Mutex<()> = Mutex::new(());

fn live_lock() -> MutexGuard<'static, ()> {
    LIVE_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

struct ScratchDir(PathBuf);

impl Drop for ScratchDir {
    fn drop(&mut self) {
        if std::thread::panicking() {
            if let Some(root) = std::env::var_os("ANYPROF_LIVE_ARTIFACTS").filter(|s| !s.is_empty())
            {
                let destination = PathBuf::from(root).join(self.0.file_name().unwrap());
                if let Err(error) = self.save_artifacts(&destination) {
                    eprintln!("could not save spawn diagnostics: {error}");
                }
            }
        } else {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
}

impl ScratchDir {
    fn save_artifacts(&self, destination: &Path) -> std::io::Result<()> {
        std::fs::create_dir_all(destination)?;
        // Copy only fixture profiles and CLI diagnostics. Never archive the
        // compiler output, binaries, command environment or unrelated files.
        for name in [
            "short.log",
            "out.pb.gz",
            "out.collapsed",
            "nonzero.log",
            "nonzero.pb.gz",
            "named.log",
            "named.pb.gz",
            "duplicate.log",
            "duplicate.pb.gz",
            "python.log",
            "py.speedscope.json",
            "py.collapsed",
        ] {
            let path = self.0.join(name);
            if path.symlink_metadata().is_ok_and(|meta| meta.is_file()) {
                std::fs::copy(path, destination.join(name))?;
            }
        }
        Ok(())
    }
}

fn scratch_dir(tag: &str) -> ScratchDir {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!(
        "anyprof-spawn-{tag}-{}-{nanos}",
        std::process::id()
    ));
    std::fs::create_dir(&dir).unwrap();
    ScratchDir(dir)
}

fn required() -> bool {
    std::env::var("ANYPROF_REQUIRE_NATIVE").ok().as_deref() == Some("1")
}

#[allow(dead_code)]
fn run_with_timeout(
    mut command: Command,
    limit: Duration,
    log: &Path,
    mut start_gate: Option<&Path>,
) -> std::process::Output {
    // A file keeps stderr available even if a timed-out grandchild still
    // holds the inherited descriptor. No pipe reader can block cleanup.
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(std::fs::File::create(log).unwrap())
        .spawn()
        .expect("spawn command");
    let started = Instant::now();
    let mut released_after = None;
    let status = loop {
        if let Some(status) = child.try_wait().expect("try_wait") {
            break status;
        }
        // With redirected stderr the CLI prints this only after Backend::start
        // returns. Do not spend the short workload's budget loading unwind tables.
        if let Some(gate) = start_gate
            && std::fs::read_to_string(log)
                .unwrap_or_default()
                .lines()
                .any(|s| s.starts_with("Recording "))
        {
            std::fs::write(gate, b"start").expect("release spawned fixture");
            start_gate = None;
            released_after = Some(started.elapsed());
        }
        if started.elapsed() > limit {
            let _ = child.kill();
            let _ = child.wait();
            panic!(
                "command timed out after {limit:?}\n{}",
                std::fs::read_to_string(log).unwrap_or_default()
            );
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let stderr = std::fs::read(log).unwrap();
    if let Ok(mut file) = std::fs::OpenOptions::new().append(true).open(log) {
        let _ = writeln!(
            file,
            "spawn_live: {status}, elapsed={:?}, workload_released_after={released_after:?}",
            started.elapsed()
        );
    }
    std::process::Output {
        status,
        stdout: Vec::new(),
        stderr,
    }
}

#[cfg(any(
    target_os = "macos",
    all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ),
    all(windows, target_arch = "x86_64"),
))]
const SHORT_RUST_SPIN: &str = r#"
use std::hint::black_box;
use std::time::{Duration, Instant};

#[inline(never)]
pub fn anyprof_spawn_spin(ms: u64) -> u64 {
    let deadline = Instant::now() + Duration::from_millis(ms);
    let mut acc = 1u64;
    while Instant::now() < deadline {
        for i in 0..4096u64 {
            acc = black_box(acc.wrapping_mul(6364136223846793005).wrapping_add(i));
        }
    }
    acc
}

fn main() {
    let mut args = std::env::args().skip(1);
    let code: i32 = args.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    let ms: u64 = args.next().and_then(|s| s.parse().ok()).unwrap_or(400);
    let mode = args.next().unwrap();
    let marker = args.next().unwrap();
    match mode.as_str() {
        "wait" => {
            let start = Instant::now();
            while !std::path::Path::new(&marker).is_file() {
                assert!(start.elapsed() < Duration::from_secs(15), "sampler never became ready");
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        "signal" => std::fs::write(marker, b"ready").unwrap(),
        _ => panic!("unknown mode"),
    }
    let val = anyprof_spawn_spin(ms);
    if val == 0 {
        std::process::exit(99);
    }
    std::process::exit(code);
}
"#;

#[cfg(any(
    target_os = "macos",
    all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ),
    all(windows, target_arch = "x86_64"),
))]
fn compile_rust_fixture(dir: &Path, stem: &str) -> PathBuf {
    let source = dir.join(format!("{stem}.rs"));
    let binary = dir.join(if cfg!(windows) {
        format!("{stem}.exe")
    } else {
        stem.to_string()
    });
    std::fs::write(&source, SHORT_RUST_SPIN).unwrap();
    let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".to_string());
    let out = Command::new(&rustc)
        .args([
            "--edition",
            "2024",
            "--crate-name",
            "anyprof_spawn_fixture",
            "-C",
            "opt-level=0",
            "-C",
            "force-frame-pointers=yes",
            "-C",
            "debuginfo=2",
            "-o",
        ])
        .arg(&binary)
        .arg(&source)
        .output()
        .unwrap_or_else(|err| panic!("spawn {rustc}: {err}"));
    assert!(
        out.status.success(),
        "rustc failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    binary
}

#[cfg(any(
    target_os = "macos",
    all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ),
    all(windows, target_arch = "x86_64"),
))]
fn anyprof_cmd() -> Command {
    let anyprof = env!("CARGO_BIN_EXE_anyprof");
    #[cfg(target_os = "macos")]
    {
        let mut cmd = Command::new("sudo");
        cmd.args(["-n", anyprof]);
        cmd
    }
    #[cfg(not(target_os = "macos"))]
    {
        Command::new(anyprof)
    }
}

#[cfg(any(
    target_os = "macos",
    all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ),
    all(windows, target_arch = "x86_64"),
))]
fn skip_if_unprivileged(stderr: &str) -> bool {
    let denied = stderr.contains("perf_event_open")
        || stderr.contains("task_for_pid")
        || stderr.contains("a password is required")
        || stderr.contains("not permitted");
    if denied && !required() {
        eprintln!("skipping spawn_live check:\n{stderr}");
        return true;
    }
    false
}

#[cfg(any(
    target_os = "macos",
    all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ),
    all(windows, target_arch = "x86_64"),
))]
#[test]
fn spawn_short_lived_fixture_captures_profile_and_propagates_exit_code() {
    let _guard = live_lock();
    let scratch = scratch_dir("short");
    let dir = &scratch.0;
    let binary = compile_rust_fixture(dir, "short-spin");
    let out_pb = dir.join("out.pb.gz");
    let start = dir.join("start");

    let mut cmd = anyprof_cmd();
    cmd.args(["rec", "-F", "200", "-o"])
        .arg(&out_pb)
        .arg("--")
        .arg(&binary)
        .args(["0", "1200", "wait"])
        .arg(&start);
    let output = run_with_timeout(
        cmd,
        Duration::from_secs(25),
        &dir.join("short.log"),
        Some(&start),
    );
    #[cfg(target_os = "macos")]
    {
        let _ = Command::new("sudo")
            .args(["-n", "chmod", "-R", "a+rX"])
            .arg(dir)
            .status();
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    if !output.status.success() {
        if skip_if_unprivileged(&stderr) {
            return;
        }
        panic!("spawn rec failed ({:?}):\n{stderr}", output.status.code());
    }
    assert!(out_pb.is_file(), "expected profile at {}", out_pb.display());
    let collapsed = dir.join("out.collapsed");
    let conv = Command::new(env!("CARGO_BIN_EXE_anyprof"))
        .args(["conv", "-i"])
        .arg(&out_pb)
        .arg("-o")
        .arg(&collapsed)
        .args(["-t", "collapsed"])
        .output()
        .expect("conv");
    assert!(
        conv.status.success(),
        "{}",
        String::from_utf8_lossy(&conv.stderr)
    );
    let folded = std::fs::read_to_string(&collapsed).unwrap();
    assert!(
        folded.contains("anyprof_spawn_spin"),
        "expected anyprof_spawn_spin in spawned profile:\n{folded}\nstderr:\n{stderr}"
    );

    // Non-zero exit code from the spawned child is propagated after saving the profile.
    let out_nonzero = dir.join("nonzero.pb.gz");
    let start = dir.join("nonzero-start");
    let mut cmd2 = anyprof_cmd();
    cmd2.args(["rec", "-F", "200", "-o"])
        .arg(&out_nonzero)
        .arg("--")
        .arg(&binary)
        .args(["7", "900", "wait"])
        .arg(&start);
    let output2 = run_with_timeout(
        cmd2,
        Duration::from_secs(25),
        &dir.join("nonzero.log"),
        Some(&start),
    );
    #[cfg(target_os = "macos")]
    {
        let _ = Command::new("sudo")
            .args(["-n", "chmod", "-R", "a+rX"])
            .arg(dir)
            .status();
    }
    assert_eq!(
        output2.status.code(),
        Some(7),
        "expected child exit code 7 to propagate, stderr:\n{}",
        String::from_utf8_lossy(&output2.stderr)
    );
    assert!(
        out_nonzero.is_file(),
        "profile should still be written when child exits non-zero"
    );
}

struct NamedFixture(Child);

impl Drop for NamedFixture {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn named_fixture(binary: &Path, ready: &Path) -> NamedFixture {
    let mut child = NamedFixture(
        Command::new(binary)
            .args(["0", "45000", "signal"])
            .arg(ready)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("spawn named fixture"),
    );
    let started = Instant::now();
    while !ready.is_file() {
        if let Some(status) = child.0.try_wait().unwrap() {
            panic!("named fixture exited before startup: {status}");
        }
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "named fixture did not start"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    child
}

#[cfg(any(
    target_os = "macos",
    all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ),
    all(windows, target_arch = "x86_64"),
))]
#[test]
fn name_flag_attaches_unique_target_and_rejects_ambiguous_names() {
    let _guard = live_lock();
    let scratch = scratch_dir("byname");
    let dir = &scratch.0;
    let unique_stem = format!("aptarget{}", std::process::id());
    let binary = compile_rust_fixture(dir, &unique_stem);

    let _child1 = named_fixture(&binary, &dir.join("one.ready"));

    let out_pb = dir.join("named.pb.gz");
    let mut cmd = anyprof_cmd();
    cmd.args(["rec", "-n", &unique_stem, "-d", "350ms", "-F", "200", "-o"])
        .arg(&out_pb);
    let res = run_with_timeout(cmd, Duration::from_secs(20), &dir.join("named.log"), None);
    #[cfg(target_os = "macos")]
    {
        let _ = Command::new("sudo")
            .args(["-n", "chmod", "-R", "a+rX"])
            .arg(dir)
            .status();
    }
    let stderr = String::from_utf8_lossy(&res.stderr);
    if !res.status.success() {
        if skip_if_unprivileged(&stderr) {
            return;
        }
        panic!("--name rec failed:\n{stderr}");
    }
    assert!(out_pb.is_file());

    // Spawn a second process with the same binary name and verify ambiguity is refused.
    let _child2 = named_fixture(&binary, &dir.join("two.ready"));
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_anyprof"));
    cmd.args(["rec", "-n", &unique_stem, "-d", "200ms", "-o"])
        .arg(dir.join("duplicate.pb.gz"));
    let dup = run_with_timeout(
        cmd,
        Duration::from_secs(10),
        &dir.join("duplicate.log"),
        None,
    );

    assert!(!dup.status.success());
    let dup_err = String::from_utf8_lossy(&dup.stderr);
    assert!(
        dup_err.contains("multiple processes") && dup_err.contains(&unique_stem),
        "expected ambiguity error, got:\n{dup_err}"
    );
}

#[cfg(any(
    target_os = "macos",
    all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ),
    all(windows, target_arch = "x86_64"),
))]
fn find_python() -> Option<PathBuf> {
    for key in [
        "ANYPROF_PYTHON_312",
        "ANYPROF_PYTHON_313",
        "ANYPROF_PYTHON_314",
        "ANYPROF_PYTHON_311",
        "ANYPROF_PYTHON",
    ] {
        if let Ok(val) = std::env::var(key) {
            let p = PathBuf::from(val.trim());
            if p.is_file() {
                return Some(p);
            }
        }
    }
    for candidate in [
        "python3.12",
        "python3.13",
        "python3.14",
        "python3.11",
        "python3",
        "python",
    ] {
        let out = Command::new(candidate)
            .args([
                "-c",
                "import sys; print(sys.executable if (3, 11) <= sys.version_info[:2] <= (3, 14) else '')",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output();
        if let Ok(out) = out
            && out.status.success()
        {
            let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !text.is_empty() {
                return Some(PathBuf::from(text));
            }
        }
    }
    None
}

#[cfg(any(
    target_os = "macos",
    all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ),
    all(windows, target_arch = "x86_64"),
))]
#[test]
fn spawn_python_captures_interpreter_frames_as_parent() {
    let _guard = live_lock();
    let Some(python) = find_python() else {
        if required() {
            panic!("supported CPython 3.11..3.14 was not found");
        }
        eprintln!("skipping spawn_python test: no CPython 3.11..3.14 found");
        return;
    };

    let scratch = scratch_dir("py");
    let dir = &scratch.0;
    let pid_file = dir.join("child.pid");
    let script = dir.join("spin_child.py");
    std::fs::write(
        &script,
        r#"import os, sys, time

def spawned_py_work():
    with open(sys.argv[1], "w") as f:
        f.write(str(os.getpid()))
    # Outlive the CLI timeout, but do not leave a busy orphan if it hangs.
    deadline = time.monotonic() + 50
    x = 0
    while time.monotonic() < deadline:
        for _ in range(4096):
            x = (x + 1) ^ 3

def entry():
    spawned_py_work()

entry()
"#,
    )
    .unwrap();

    let out_json = dir.join("py.speedscope.json");
    let mut cmd = anyprof_cmd();
    cmd.args(["rec", "-d", "2s", "-F", "200", "-o"])
        .arg(&out_json)
        .arg("--")
        .arg(&python)
        .arg("-S")
        .arg(&script)
        .arg(&pid_file);
    let output = run_with_timeout(cmd, Duration::from_secs(45), &dir.join("python.log"), None);
    #[cfg(target_os = "macos")]
    {
        let _ = Command::new("sudo")
            .args(["-n", "chmod", "-R", "a+rX"])
            .arg(dir)
            .status();
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    if !output.status.success() {
        if skip_if_unprivileged(&stderr) {
            return;
        }
        panic!(
            "anyprof rec -- python failed ({:?}):\n{stderr}",
            output.status.code()
        );
    }
    assert!(
        stderr.contains("using backend 'python'"),
        "expected python backend for spawned script:\n{stderr}"
    );
    let child_pid = std::fs::read_to_string(&pid_file)
        .unwrap_or_else(|err| panic!("Python fixture did not start: {err}\n{stderr}"))
        .trim()
        .parse::<u32>()
        .expect("Python fixture pid");
    let started = Instant::now();
    while anyprof_core::process_exists(child_pid) {
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "spawned child pid {child_pid} was left running"
        );
        std::thread::sleep(Duration::from_millis(25));
    }
    let collapsed = dir.join("py.collapsed");
    let conv = Command::new(env!("CARGO_BIN_EXE_anyprof"))
        .args(["conv", "-i"])
        .arg(&out_json)
        .arg("-o")
        .arg(&collapsed)
        .args(["-t", "collapsed"])
        .output()
        .expect("conv");
    assert!(
        conv.status.success(),
        "{}",
        String::from_utf8_lossy(&conv.stderr)
    );
    let folded = std::fs::read_to_string(&collapsed).unwrap();
    assert!(
        folded.contains("[python] spawned_py_work"),
        "expected [python] spawned_py_work in:\n{folded}\nstderr:\n{stderr}"
    );
}
