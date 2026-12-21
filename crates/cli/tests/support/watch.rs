//! Drive `soroban-guard scan --watch` as a child process (#1186).
//!
//! [`WatchProcess`] spawns the real binary with piped output, collects stdout
//! and stderr line by line on background threads, and lets a test wait for
//! the watcher to be ready, count re-scans and stop the process. It works the
//! same with `--json` / `--sarif`, so structured-output regressions in watch
//! mode can reuse it.

use std::io::{BufRead, BufReader, Read};
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

/// Generous timeouts: CI machines can be slow, and none of these are hit when
/// the test passes except [`QUIET`].
pub const STARTUP: Duration = Duration::from_secs(30);
pub const RESCAN: Duration = Duration::from_secs(15);
/// How long to wait to be confident that *no* further re-scan is coming. Well
/// above the 300 ms debounce window.
pub const QUIET: Duration = Duration::from_millis(2_000);

const RESCAN_MARKER: &str = "re-scanning";
const READY_MARKER: &str = "Watching ";

pub struct WatchProcess {
    child: Child,
    stdout: Arc<Mutex<String>>,
    stderr: Arc<Mutex<String>>,
}

fn collect(stream: impl Read + Send + 'static) -> Arc<Mutex<String>> {
    let buf = Arc::new(Mutex::new(String::new()));
    let sink = Arc::clone(&buf);
    thread::spawn(move || {
        for line in BufReader::new(stream).lines().map_while(Result::ok) {
            let mut b = sink.lock().unwrap();
            b.push_str(&line);
            b.push('\n');
        }
    });
    buf
}

impl WatchProcess {
    /// Starts `soroban-guard scan <dir> --watch --no-color --no-clear <extra…>`
    /// and waits until the watcher is installed, so file changes made after
    /// this returns are guaranteed to be seen.
    pub fn start(dir: &Path, extra: &[&str]) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_soroban-guard"))
            .arg("scan")
            .arg(dir)
            .args(["--watch", "--no-color", "--no-clear"])
            .args(extra)
            .env("NO_COLOR", "1")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("failed to spawn soroban-guard");
        let stdout = collect(child.stdout.take().unwrap());
        let stderr = collect(child.stderr.take().unwrap());
        let process = WatchProcess {
            child,
            stdout,
            stderr,
        };
        assert!(
            process.wait_for(STARTUP, |p| p.stderr().contains(READY_MARKER)),
            "watcher never became ready; stderr:\n{}",
            process.stderr()
        );
        // Let the platform watcher settle (FSEvents on macOS starts slightly
        // after `watch()` returns) before the test touches anything.
        thread::sleep(Duration::from_millis(500));
        process
    }

    pub fn stdout(&self) -> String {
        self.stdout.lock().unwrap().clone()
    }

    pub fn stderr(&self) -> String {
        self.stderr.lock().unwrap().clone()
    }

    /// Re-scans so far (the initial scan is not counted).
    pub fn rescans(&self) -> usize {
        self.stderr().matches(RESCAN_MARKER).count()
    }

    /// Polls `done` until it holds or `timeout` passes.
    pub fn wait_for(&self, timeout: Duration, done: impl Fn(&Self) -> bool) -> bool {
        let deadline = Instant::now() + timeout;
        loop {
            if done(self) {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            thread::sleep(Duration::from_millis(25));
        }
    }

    /// Waits for re-scan number `n`, then for [`QUIET`] more, and returns the
    /// final count so callers can assert that exactly `n` happened.
    pub fn rescans_after_settling(&self, n: usize) -> usize {
        self.wait_for(RESCAN, |p| p.rescans() >= n);
        thread::sleep(QUIET);
        self.rescans()
    }

    /// Sends SIGINT, as Ctrl-C would, and waits for the process to exit.
    #[cfg(unix)]
    pub fn interrupt(mut self) -> ExitStatus {
        let status = Command::new("kill")
            .args(["-INT", &self.child.id().to_string()])
            .status()
            .expect("run kill");
        assert!(status.success(), "kill -INT failed");
        self.wait_exit(Duration::from_secs(10))
            .expect("soroban-guard did not exit within 10 s of SIGINT")
    }

    fn wait_exit(&mut self, timeout: Duration) -> Option<ExitStatus> {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if let Some(status) = self.child.try_wait().expect("try_wait") {
                return Some(status);
            }
            thread::sleep(Duration::from_millis(25));
        }
        None
    }
}

impl Drop for WatchProcess {
    fn drop(&mut self) {
        // Never leave a watcher running if a test fails half way.
        if let Ok(None) = self.child.try_wait() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}
