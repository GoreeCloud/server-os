#!/usr/bin/env python3
"""Read-only, offline recipe checks; never invokes package managers or image builds."""
from pathlib import Path
import configparser
import json
import shutil
import stat
import sys

ROOT = Path(__file__).resolve().parents[1]
CORE = ROOT / "images" / "core"
EXPECTED = {"Distribution": {"Distribution":"debian","Release":"trixie","Architecture":"x86-64"},
 "Output":{"Format":"disk","Output":"goreecloud-server-os-core","OutputDirectory":"mkosi.output","ImageId":"goreecloud-server-os","ImageVersion":"0.1.0-dev.1"},
 "Validation":{"Checksum":"yes"},
 "Content":{"Bootable":"yes","Bootloader":"systemd-boot","BiosBootloader":"none","RootPassword":"hashed:!","Autologin":"no","Ssh":"never","RemoveFiles":"/etc/ssh/ssh_host_*,/root/.ssh,/home/*","Packages":"systemd,systemd-sysv,systemd-boot,systemd-boot-efi,systemd-ukify,linux-image-amd64,dracut,dbus,iproute2,openssh-server","KernelCommandLine":"console=tty0 console=ttyS0,115200n8"}}
REGULAR = {
    "mkosi.conf",
    "mkosi.extra/usr/lib/goreecloud-server-os/release",
    "mkosi.extra/etc/ssh/sshd_config.d/00-goreecloud.conf",
    "mkosi.extra/usr/lib/systemd/system/gc-os-boot-evidence.service",
}
LINKS = {
    "mkosi.extra/etc/systemd/system/" + name: "/dev/null"
    for name in ("ssh.service", "ssh.socket", "sshd.service", "sshd.socket")
}
LINKS["mkosi.extra/etc/systemd/system/multi-user.target.wants/gc-os-boot-evidence.service"] = (
    "/usr/lib/systemd/system/gc-os-boot-evidence.service"
)
DIRECTORIES = {
    str(parent)
    for name in REGULAR | LINKS.keys()
    for parent in Path(name).parents
    if parent != Path(".")
}
UNIT = b"""[Unit]
Description=GoreeCloud development image boot marker (not attestation)
After=local-fs.target
[Service]
Type=oneshot
ExecStart=/usr/bin/gc-os status --json
StandardOutput=journal+console
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
[Install]
WantedBy=multi-user.target
"""

def check_tree(core: Path) -> list[str]:
    """Validate exact paths and types before reading any payload."""
    if not stat.S_ISDIR(core.lstat().st_mode):
        return ["recipe root must be a real directory"]
    seen = set()
    pending = [core]
    while pending:
        for path in pending.pop().iterdir():
            name = path.relative_to(core).as_posix()
            mode = path.lstat().st_mode
            seen.add(name)
            if name in DIRECTORIES and stat.S_ISDIR(mode):
                pending.append(path)
            elif name in REGULAR and stat.S_ISREG(mode):
                if mode & 0o7022 or mode & 0o111:
                    return ["unsafe regular file mode: " + name]
            elif name in LINKS and stat.S_ISLNK(mode):
                if path.readlink() != Path(LINKS[name]):
                    return ["invalid recipe link: " + name]
            else:
                return ["unexpected recipe path or type: " + name]
    if seen != REGULAR | LINKS.keys() | DIRECTORIES:
        return ["missing recipe paths"]
    return []

def check_recipe(core: Path) -> list[str]:
    errors = []
    try:
        errors = check_tree(core)
        if errors:
            return errors
        parser = configparser.ConfigParser(interpolation=None, strict=True)
        parser.optionxform = str
        parser.read_string((core/"mkosi.conf").read_text(encoding="utf-8"))
        if parser.defaults() or {s: dict(parser[s]) for s in parser.sections()} != EXPECTED:
            errors.append("recipe differs from reviewed baseline")
        marker = core/"mkosi.extra/usr/lib/goreecloud-server-os/release"
        if marker.read_bytes() != b"goreecloud-server-os\n0.1.0-dev.1\ncore\n":
            errors.append("release marker mismatch")
        ssh = core/"mkosi.extra/etc/ssh/sshd_config.d/00-goreecloud.conf"
        if ssh.read_bytes() != b"PermitRootLogin no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nPubkeyAuthentication yes\nPermitEmptyPasswords no\nDisableForwarding yes\n":
            errors.append("SSH policy mismatch")
        unit = core/"mkosi.extra/usr/lib/systemd/system/gc-os-boot-evidence.service"
        if unit.read_bytes() != UNIT:
            errors.append("boot evidence unit mismatch")
    except (OSError, UnicodeError, configparser.Error) as e:
        errors.append("invalid recipe: "+type(e).__name__)
    return errors

def main() -> int:
    if len(sys.argv) != 2 or sys.argv[1] not in {"recipe","host"}:
        print("usage: preflight.py recipe|host",file=sys.stderr)
        return 2
    errors = check_recipe(CORE)
    tools = {n: shutil.which(n) is not None for n in ("cargo","mkosi","qemu-system-x86_64","systemd-repart")}
    missing = [n for n,v in tools.items() if not v]
    print(json.dumps({"schema":1,"recipe_errors":errors,"tools_present":tools,
         "missing_tools":missing,"image_built":False,"boot_verified":False,
         "note":"presence is not version, trust, or runtime qualification"},sort_keys=True))
    return int(bool(errors or (sys.argv[1]=="host" and missing)))
if __name__ == "__main__":
    raise SystemExit(main())
