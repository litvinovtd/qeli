//! Bounded, streaming validation before restore. No extraction or live config writes.
use std::collections::HashSet;
use std::io::{self, Read};
use std::os::fd::AsRawFd;
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

pub(super) const MAX_BYTES: u64 = 64 * 1024 * 1024;
const MAX_ENTRIES: usize = 5_000;
const MAX_LINE: usize = 8 * 1024;
const MAX_STDERR: usize = 16 * 1024;

#[derive(Default)]
struct Listing {
    line: Vec<u8>,
    entries: usize,
    bytes: u64,
    members: Option<HashSet<String>>,
    statistics: bool,
}

impl Listing {
    fn feed(&mut self, bytes: &[u8]) -> Result<(), String> {
        for &byte in bytes {
            if byte == b'\n' {
                self.entry()?;
                self.line.clear();
            } else {
                if self.line.len() == MAX_LINE {
                    return Err("refused: archive listing line too long".into());
                }
                self.line.push(byte);
            }
        }
        Ok(())
    }

    fn entry(&mut self) -> Result<(), String> {
        let line = std::str::from_utf8(&self.line)
            .map_err(|_| "refused: non-UTF8 archive listing")?
            .trim();
        if line.is_empty() {
            return Ok(());
        }
        self.entries += 1;
        if self.entries > MAX_ENTRIES {
            return Err(format!(
                "refused: archive contains more than {MAX_ENTRIES} entries"
            ));
        }
        if !matches!(line.as_bytes()[0], b'-' | b'd') {
            return Err("refused: archive contains a symlink/hardlink/special entry".into());
        }
        if line.starts_with('-')
            && line.as_bytes()[..line.len().min(10)]
                .iter()
                .any(|byte| matches!(byte, b'x' | b's' | b't'))
        {
            return Err("refused: archive contains an executable file".into());
        }
        let mut fields = line.split_whitespace();
        let size = fields
            .nth(2)
            .and_then(|s| s.parse::<u64>().ok())
            .ok_or("refused: invalid archive entry size")?;
        self.bytes = self
            .bytes
            .checked_add(size)
            .ok_or("refused: archive size overflow")?;
        if self.bytes > MAX_BYTES {
            return Err("refused: archive expands to more than 64 MiB".into());
        }
        // Strip GNU tar's five metadata fields without changing spaces in the filename.
        let mut name = line;
        for _ in 0..5 {
            name = name
                .split_once(char::is_whitespace)
                .map_or("", |(_, rest)| rest.trim_start());
        }
        if name == super::STATS_MEMBER {
            if self.statistics || !line.starts_with('-') {
                return Err("refused: statistics snapshot must be a single regular file".into());
            }
            self.statistics = true;
        } else if name.is_empty()
            || name.starts_with('/')
            || name.split('/').any(|component| component == "..")
            || !(name == "qeli" || name.starts_with("qeli/"))
        {
            return Err("refused: archive path must be under qeli/ without '..'".into());
        }
        if let Some(members) = &mut self.members {
            members.insert(name.trim_end_matches('/').to_owned());
        }
        Ok(())
    }

    fn finish(&mut self) -> Result<usize, String> {
        if !self.line.is_empty() {
            self.entry()?;
            self.line.clear();
        }
        if self.entries == 0 {
            return Err("archive is empty".into());
        }
        Ok(self.entries)
    }
}

struct Process(Child, bool);
impl Drop for Process {
    fn drop(&mut self) {
        if !self.1 {
            // tar may spawn gzip; kill the isolated process group, then reap the leader.
            unsafe {
                libc::kill(-(self.0.id() as i32), libc::SIGKILL);
            }
            let _ = self.0.wait();
        }
    }
}

fn nonblocking(pipe: &impl AsRawFd) -> Result<(), String> {
    let fd = pipe.as_raw_fd();
    // SAFETY: the live pipe owns fd; only its file status flags are changed.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(format!("tar pipe setup: {}", io::Error::last_os_error()));
    }
    Ok(())
}

#[cfg(test)]
fn run(command: Command, deadline: Duration) -> Result<usize, String> {
    run_until(command, Instant::now() + deadline).map(|(count, _)| count)
}

fn run_until(mut command: Command, until: Instant) -> Result<(usize, bool), String> {
    if Instant::now() >= until {
        return Err("tar listing timed out".into());
    }
    let mut process = Process(
        command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .process_group(0)
            .spawn()
            .map_err(|e| format!("tar list failed: {e}"))?,
        false,
    );
    let mut stdout = process.0.stdout.take().ok_or("missing tar stdout")?;
    let mut stderr = process.0.stderr.take().ok_or("missing tar stderr")?;
    nonblocking(&stdout)?;
    nonblocking(&stderr)?;
    let mut listing = Listing::default();
    let mut errors = Vec::new();
    let mut out_eof = false;
    let mut err_eof = false;
    let mut buffer = [0u8; 4096];
    loop {
        if Instant::now() >= until {
            return Err("tar listing timed out".into());
        }
        // At most one bounded chunk per pipe/iteration; neither a chatty child nor a
        // full stderr pipe can starve the deadline or the other pipe.
        if !out_eof {
            match stdout.read(&mut buffer) {
                Ok(0) => out_eof = true,
                Ok(n) => listing.feed(&buffer[..n])?,
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) => {}
                Err(e) => return Err(format!("tar stdout: {e}")),
            }
        }
        if !err_eof {
            match stderr.read(&mut buffer) {
                Ok(0) => err_eof = true,
                Ok(n) => {
                    if errors.len() + n > MAX_STDERR {
                        return Err("tar diagnostics limit exceeded".into());
                    }
                    errors.extend_from_slice(&buffer[..n]);
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) => {}
                Err(e) => return Err(format!("tar stderr: {e}")),
            }
        }
        if out_eof && err_eof {
            if let Some(status) = process.0.try_wait().map_err(|e| format!("tar wait: {e}"))? {
                process.1 = true;
                if !status.success() {
                    return Err(format!(
                        "not a valid tar.gz: {}",
                        String::from_utf8_lossy(&errors)
                    ));
                }
                return listing.finish().map(|count| (count, listing.statistics));
            }
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}

pub(super) fn validate_archive(path: &str, until: Instant) -> Result<(usize, bool), String> {
    let mut command = super::tar_command();
    command.args(["tzvf", path]);
    run_until(command, until)
}

/// Apply the same structural and size limits before serving a portable download.
pub(super) fn generated_members(bytes: &[u8], until: Instant) -> Result<HashSet<String>, String> {
    let mut command = super::tar_command();
    command.args(["tzvf", "-"]);
    let output = crate::system_command::Command::from(command)
        .output_bounded(until, super::ARCHIVE_TEXT_LIMIT, Some(bytes))
        .map_err(|error| format!("cannot inspect generated backup: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "generated backup cannot be listed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    let mut listing = Listing {
        members: Some(HashSet::new()),
        ..Listing::default()
    };
    listing.feed(&output.stdout)?;
    listing.finish()?;
    Ok(listing.members.unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn actual_tar_valid_archive_and_many_empty_entries() {
        use std::io::Write;
        let dir = std::env::temp_dir().join(format!(
            "qeli-listing-test-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir(&dir).unwrap();
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(dir.clone());
        std::fs::create_dir(dir.join("qeli")).unwrap();
        let archive = dir.join("test.tgz");
        for count in [1, MAX_ENTRIES + 1] {
            let mut tar = Command::new("tar")
                .env_remove("TAR_OPTIONS")
                .arg("czf")
                .arg(&archive)
                .arg("--no-recursion")
                .arg("-C")
                .arg(&dir)
                .args(["-T", "-"])
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            tar.stdin
                .take()
                .unwrap()
                .write_all("qeli\n".repeat(count).as_bytes())
                .unwrap();
            assert!(tar.wait().unwrap().success());
            let result = validate_archive(
                archive.to_str().unwrap(),
                Instant::now() + Duration::from_secs(30),
            );
            let bytes = std::fs::read(&archive).unwrap();
            let generated = generated_members(&bytes, Instant::now() + Duration::from_secs(30));
            if count == 1 {
                assert_eq!(result.unwrap(), (1, false));
                assert_eq!(generated.unwrap(), HashSet::from(["qeli".into()]));
            } else {
                assert!(result.unwrap_err().contains("entries"));
                assert!(generated.unwrap_err().contains("entries"));
            }
        }
    }

    #[test]
    fn listing_accepts_two_dots_in_a_normal_profile_name() {
        let mut listing = Listing {
            members: Some(HashSet::new()),
            ..Listing::default()
        };
        listing
            .feed(b"-rw------- root/root 0 date time qeli/clients/site..east.conf\n")
            .unwrap();
        assert_eq!(listing.finish().unwrap(), 1);
        assert!(listing
            .members
            .unwrap()
            .contains("qeli/clients/site..east.conf"));
    }

    #[test]
    fn statistics_are_only_allowed_as_one_top_level_regular_file() {
        let row = b"-rw------- root/root 8192 date time statistics.sqlite3\n";
        let mut listing = Listing::default();
        listing.feed(row).unwrap();
        assert!(listing.statistics);
        assert!(listing.feed(row).is_err());
        for invalid in [
            b"drwx------ root/root 0 date time statistics.sqlite3\n".as_slice(),
            b"-rw------- root/root 0 date time statistics.sqlite3-wal\n",
            b"-rw------- root/root 0 date time statistics.sqlite3/db\n",
        ] {
            assert!(Listing::default().feed(invalid).is_err());
        }
    }

    #[test]
    fn budgets_apply_incrementally() {
        let row = b"-rw------- root/root 0 2026-09-16 12:00 qeli/config.ini\n";
        let mut listing = Listing::default();
        for _ in 0..MAX_ENTRIES {
            listing.feed(row).unwrap();
        }
        assert!(listing.feed(row).unwrap_err().contains("entries"));
        assert_eq!(listing.entries, MAX_ENTRIES + 1);
        assert!(Listing::default().feed(&vec![b'x'; MAX_LINE + 1]).is_err());
        assert!(Listing::default()
            .feed(b"-rw------- root/root 67108865 date time qeli/a\n")
            .is_err());
        for row in [
            b"lrwxrwxrwx root/root 0 date time qeli/link\n".as_slice(),
            b"-rw------- root/root 0 date time qeli/../etc/passwd\n",
            b"-rw------- root/root invalid date time qeli/a\n",
        ] {
            assert!(Listing::default().feed(row).is_err());
        }
    }

    #[test]
    fn hanging_child_and_stderr_flood_are_bounded() {
        let mut command = Command::new("sh");
        command.args(["-c", "sleep 30"]);
        let start = Instant::now();
        assert!(run(command, Duration::from_millis(100))
            .unwrap_err()
            .contains("timed out"));
        assert!(start.elapsed() < Duration::from_secs(3));
        let mut command = Command::new("sh");
        command.args([
            "-c",
            "while :; do printf 'lots of diagnostics\\n' >&2; done",
        ]);
        assert!(run(command, Duration::from_secs(2))
            .unwrap_err()
            .contains("diagnostics limit"));
    }
}
