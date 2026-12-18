//! Standalone helper for native health probe and descendant cleanup tests.
use std::path::Path;
use std::process::{Command, ExitCode};
use std::thread::sleep;
use std::time::Duration;

fn main() -> ExitCode {
    let dir = Path::new(env!("FLUXHEIM_PROBE_DIR"));
    match std::env::args().nth(1).as_deref() {
        Some("--help") => ExitCode::SUCCESS,
        Some("--leader") => {
            // Deliberately leave a running descendant when the probe exits.
            let _child = Command::new(dir.join("probe.exe"))
                .arg("--descendant")
                .spawn()
                .unwrap();
            for _ in 0..300 {
                if dir.join("started").exists() {
                    return ExitCode::SUCCESS;
                }
                sleep(Duration::from_millis(10));
            }
            ExitCode::FAILURE
        }
        Some("--descendant") => {
            std::fs::write(dir.join("started"), []).unwrap();
            sleep(Duration::from_secs(1));
            std::fs::write(dir.join("leaked"), []).unwrap();
            ExitCode::SUCCESS
        }
        _ => ExitCode::FAILURE,
    }
}
