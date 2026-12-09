#![forbid(unsafe_code)]
use std::fs::File;
use std::io::{self, Read, Write};

const RELEASE: &str = "/usr/lib/goreecloud-server-os/release";
const MAX: u64 = 256;
const EXPECTED: &str = "goreecloud-server-os\n0.1.0-dev.1\ncore\n";
const HELP: &str = "gc-os 0.1.0-dev.1\nUsage: gc-os [--help|--version|status [--json]|doctor [--json]]\nRead-only development foundation; no OS administration.\n";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Marker {
    Matching,
    Absent,
    Invalid,
    Unavailable,
}
impl Marker {
    fn label(self) -> &'static str {
        match self {
            Self::Matching => "matching",
            Self::Absent => "absent",
            Self::Invalid => "invalid",
            Self::Unavailable => "unavailable",
        }
    }
}
fn classify(input: &[u8]) -> Marker {
    if input == EXPECTED.as_bytes() {
        Marker::Matching
    } else {
        Marker::Invalid
    }
}
fn marker() -> Marker {
    // Reject special files and symlinks before opening this root-owned path.
    match std::fs::symlink_metadata(RELEASE) {
        Ok(m) if !m.is_file() || m.len() > MAX => return Marker::Invalid,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Marker::Absent,
        Err(_) => return Marker::Unavailable,
        _ => {}
    }
    let f = match File::open(RELEASE) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Marker::Absent,
        Err(_) => return Marker::Unavailable,
    };
    // Trusted local OS path only; never accept a caller-supplied file.
    if !f.metadata().is_ok_and(|m| m.is_file() && m.len() <= MAX) {
        return Marker::Invalid;
    }
    let mut data = Vec::new();
    match f.take(MAX + 1).read_to_end(&mut data) {
        Ok(_) => classify(&data),
        Err(_) => Marker::Unavailable,
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Command {
    Help,
    Version,
    Status(bool),
    Doctor(bool),
}
fn parse(args: &[String]) -> Option<Command> {
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        [] | ["--help"] | ["-h"] => Some(Command::Help),
        ["--version"] | ["-V"] => Some(Command::Version),
        ["status"] => Some(Command::Status(false)),
        ["status", "--json"] => Some(Command::Status(true)),
        ["doctor"] => Some(Command::Doctor(false)),
        ["doctor", "--json"] => Some(Command::Doctor(true)),
        _ => None,
    }
}
fn report(m: Marker, doctor: bool, json: bool) -> (String, u8) {
    let scope = if m == Marker::Matching {
        "development-image-marker"
    } else {
        "unqualified-host"
    };
    let readiness = "unverified";
    let output = if json {
        format!("{{\"schema\":1,\"command\":\"{}\",\"marker\":\"{}\",\"scope\":\"{}\",\"readiness\":\"{}\",\"boot_integrity\":null,\"mutation\":false}}\n",
            if doctor {"doctor"} else {"status"},m.label(),scope,readiness)
    } else {
        format!(
            "Marker: {}\nScope: {}\nReadiness: {}\nBoot integrity: unknown\nMutation: disabled\n",
            m.label(),
            scope,
            readiness
        )
    };
    // Doctor always fails closed: an identity marker is not proof of a healthy boot.
    (
        output,
        if doctor || matches!(m, Marker::Invalid | Marker::Unavailable) {
            1
        } else {
            0
        },
    )
}
fn main() -> std::process::ExitCode {
    let args: Vec<String> = match std::env::args_os()
        .skip(1)
        .map(|x| x.into_string())
        .collect()
    {
        Ok(args) => args,
        Err(_) => {
            eprintln!("invalid argument encoding");
            return 2.into();
        }
    };
    let (output, code) = match parse(&args) {
        Some(Command::Help) => (HELP.to_string(), 0),
        Some(Command::Version) => (format!("gc-os {}\n", env!("CARGO_PKG_VERSION")), 0),
        Some(Command::Status(j)) => report(marker(), false, j),
        Some(Command::Doctor(j)) => report(marker(), true, j),
        None => {
            eprintln!("invalid command; see gc-os --help");
            return 2.into();
        }
    };
    if io::stdout().lock().write_all(output.as_bytes()).is_err() {
        return 1.into();
    }
    code.into()
}
#[cfg(test)]
mod tests {
    use super::*;
    fn args(s: &[&str]) -> Vec<String> {
        s.iter().map(|s| s.to_string()).collect()
    }
    #[test]
    fn strict_commands() {
        assert_eq!(
            parse(&args(&["status", "--json"])),
            Some(Command::Status(true))
        );
        assert_eq!(parse(&args(&["doctor"])), Some(Command::Doctor(false)));
        for a in [
            &["update", "stage"][..],
            &["status", "--json", "--json"],
            &["--json"],
            &["status", "/tmp/x"],
        ] {
            assert_eq!(parse(&args(a)), None);
        }
    }
    #[test]
    fn exact_marker() {
        assert_eq!(classify(EXPECTED.as_bytes()), Marker::Matching);
        for b in [
            b"".as_slice(),
            b"goreecloud-server-os\n".as_slice(),
            b"\xff".as_slice(),
            &[0; 257],
        ] {
            assert_eq!(classify(b), Marker::Invalid);
        }
    }
    #[test]
    fn marker_does_not_attest_boot() {
        let (s, c) = report(Marker::Matching, true, true);
        assert_eq!(c, 1);
        assert!(s.contains("\"boot_integrity\":null"));
        assert!(s.contains("\"readiness\":\"unverified\""));
    }
    #[test]
    fn foreign_host_is_not_os() {
        let (s, c) = report(Marker::Absent, false, true);
        assert_eq!(c, 0);
        assert!(s.contains("unqualified-host"));
    }
    #[test]
    fn damaged_marker_fails() {
        for m in [Marker::Invalid, Marker::Unavailable] {
            assert_eq!(report(m, false, true).1, 1);
        }
    }
}
