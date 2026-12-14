//! Running a program and keeping its output.

use std::fs::File;
use std::io::{self, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Exited with this code.
    Exited(i32),
    /// Killed after the timeout.
    TimedOut(u64),
    /// Ended without an exit code (a signal, on Unix).
    Killed,
}

/// Run `exe` with `args`, standard output and standard error both appended
/// to `out` (as `2>&1` would), standard input empty, no window.
pub fn run(exe: &Path, args: &[String], out: &File, timeout: Duration) -> io::Result<Outcome> {
    let mut cmd = Command::new(exe);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::from(out.try_clone()?))
        .stderr(Stdio::from(out.try_clone()?));
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let mut child = cmd.spawn()?;
    let start = Instant::now();
    loop {
        if let Some(st) = child.try_wait()? {
            return Ok(match st.code() {
                Some(c) => Outcome::Exited(c),
                None => Outcome::Killed,
            });
        }
        if start.elapsed() >= timeout {
            let _ = child.kill();
            let _ = child.wait();
            return Ok(Outcome::TimedOut(timeout.as_secs()));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Write a section title as the script did between runs of one command.
pub fn title(out: &mut File, t: &str) -> io::Result<()> {
    writeln!(out, "=== {t} ===")
}

/// One argument shown the way a Windows command line would quote it.
pub fn show_arg(a: &str) -> String {
    if a.is_empty() || a.contains([' ', '\t', '"']) {
        format!("\"{}\"", a.replace('"', "\\\""))
    } else {
        a.to_string()
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn output_and_timeout() {
        let dir = std::env::temp_dir().join(format!("pounce-cmd-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("out.txt");
        let f = File::options().create(true).append(true).open(&p).unwrap();
        let sh = Path::new("/bin/sh");
        let r = run(
            sh,
            &["-c".into(), "echo out; echo err >&2; exit 3".into()],
            &f,
            Duration::from_secs(10),
        )
        .unwrap();
        assert_eq!(r, Outcome::Exited(3));
        let r = run(
            sh,
            &["-c".into(), "echo slow; sleep 5".into()],
            &f,
            Duration::from_millis(300),
        )
        .unwrap();
        assert_eq!(r, Outcome::TimedOut(0));
        let text = std::fs::read_to_string(&p).unwrap();
        assert!(
            text.contains("out\n") && text.contains("err\n") && text.contains("slow\n"),
            "{text}"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
