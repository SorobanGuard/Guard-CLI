pub mod baseline;
pub mod config;

use std::io::{self, Write};

/// Write `text` to stdout through a locked writer, handling errors instead of
/// panicking like `println!` does.
///
/// - `BrokenPipe` (e.g. `soroban-guard scan . | head`) ends the program quietly
///   while preserving the scan-result exit code (0 or 1).
/// - Any other write error (e.g. a full disk) prints a clear message to stderr
///   and exits with code 2.
///
/// Returns `true` if the output was written successfully, `false` if the pipe
/// was closed early (caller should stop writing and exit with its result code).
pub fn write_stdout(text: &str) -> bool {
    let stdout = io::stdout();
    let mut handle = stdout.lock();
    match handle.write_all(text.as_bytes()).and_then(|_| handle.flush()) {
        Ok(()) => true,
        Err(err) if err.kind() == io::ErrorKind::BrokenPipe => false,
        Err(err) => {
            eprintln!("error: failed writing to stdout: {err}");
            std::process::exit(2);
        }
    }
}
