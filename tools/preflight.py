#!/usr/bin/env python3
"""Read-only, offline recipe checks; never invokes package managers or image builds."""
from pathlib import Path
import configparser
import json
import shutil
import sys

ROOT = Path(__file__).resolve().parents[1]
CORE = ROOT / "images" / "core"
EXPECTED = {"Distribution": {"Distribution":"debian","Release":"trixie","Architecture":"x86-64"},
 "Output":{"Format":"disk","Output":"goreecloud-server-os-core","OutputDirectory":"mkosi.output","ImageId":"goreecloud-server-os","ImageVersion":"0.1.0-dev.1"},
 "Validation":{"Checksum":"yes"},
 "Content":{"Bootable":"yes","Bootloader":"systemd-boot","BiosBootloader":"none","RootPassword":"hashed:!","Autologin":"no","Ssh":"never","Packages":"systemd,systemd-sysv,systemd-boot,systemd-boot-efi,systemd-ukify,linux-image-amd64,dracut,dbus,iproute2,openssh-server","KernelCommandLine":"console=tty0 console=ttyS0,115200n8"}}
def check_recipe(core: Path) -> list[str]:
    errors = []
    try:
        parser = configparser.ConfigParser(interpolation=None, strict=True)
        parser.optionxform = str
        parser.read_string((core/"mkosi.conf").read_text())
        if parser.defaults() or {s: dict(parser[s]) for s in parser.sections()} != EXPECTED:
            errors.append("recipe differs from reviewed baseline")
        marker = core/"mkosi.extra/usr/lib/goreecloud-server-os/release"
        if marker.read_bytes() != b"goreecloud-server-os\n0.1.0-dev.1\ncore\n":
            errors.append("release marker mismatch")
        ssh = core/"mkosi.extra/etc/ssh/sshd_config.d/00-goreecloud.conf"
        if ssh.read_text() != "PermitRootLogin no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nPubkeyAuthentication yes\nPermitEmptyPasswords no\nDisableForwarding yes\n":
            errors.append("SSH policy mismatch")
        for name in ("ssh.service","ssh.socket","sshd.service","sshd.socket"):
            mask = core/"mkosi.extra/etc/systemd/system"/name
            if not mask.is_symlink() or mask.readlink() != Path("/dev/null"):
                errors.append("missing SSH mask: "+name)
        allowed = {"mkosi.conf", "mkosi.extra/usr/lib/goreecloud-server-os/release",
            "mkosi.extra/etc/ssh/sshd_config.d/00-goreecloud.conf",
            "mkosi.extra/usr/lib/systemd/system/gc-os-boot-evidence.service",
            "mkosi.extra/etc/systemd/system/multi-user.target.wants/gc-os-boot-evidence.service"}
        allowed.update("mkosi.extra/etc/systemd/system/"+name for name in ("ssh.service","ssh.socket","sshd.service","sshd.socket"))
        actual = {str(p.relative_to(core)) for p in core.rglob("*") if p.is_symlink() or not p.is_dir()}
        if actual != allowed:
            errors.append("unexpected or missing recipe files")
        wants = core/"mkosi.extra/etc/systemd/system/multi-user.target.wants/gc-os-boot-evidence.service"
        if not wants.is_symlink() or wants.readlink() != Path("/usr/lib/systemd/system/gc-os-boot-evidence.service"):
            errors.append("invalid boot evidence service link")
        for path in core.rglob("*"):
            if path.is_symlink() and str(path.relative_to(core)) not in allowed:
                errors.append("unexpected symlink")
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
