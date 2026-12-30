#!/usr/bin/env python3
"""Read-only inspection of a disposable, un-enrolled core image.

This is a limited offline policy check, not runtime authentication evidence.
Never print guest account records, keys, paths from the guest or API errors.
"""
import hashlib
import json
import os
from pathlib import Path
import stat
import sys

MAX_FILE = 64 * 1024
MAX_IMAGE = 4 * 1024**3
SSH_POLICY = (b"PermitRootLogin no\nPasswordAuthentication no\n"
              b"KbdInteractiveAuthentication no\nPubkeyAuthentication yes\n"
              b"PermitEmptyPasswords no\nDisableForwarding yes\n")
MASKS = ("ssh.service", "ssh.socket", "sshd.service", "sshd.socket")


def records(raw, count):
    lines = raw.decode("ascii").splitlines()
    result = {}
    for line in lines:
        fields = line.split(":")
        if len(fields) != count or not fields[0] or fields[0] in result:
            raise ValueError("invalid account record")
        result[fields[0]] = fields
    if not result:
        raise ValueError("empty account database")
    return result


def accounts_ok(passwd, shadow):
    users, secrets = records(passwd, 7), records(shadow, 9)
    if users.keys() != secrets.keys() or "root" not in users:
        return False
    for name, entry in users.items():
        uid, gid = int(entry[2]), int(entry[3])
        if uid < 0 or gid < 0 or entry[1] != "x":
            return False
        if name == "root":
            if (uid, gid, entry[5]) != (0, 0, "/root"):
                return False
        elif uid == 0 or (uid >= 1000 and (name, uid) != ("nobody", 65534)):
            return False
        # Empty, password hashes and unknown lock representations fail closed.
        if not secrets[name][1].startswith(("!", "*")):
            return False
    return True


def directory(g, path):
    return stat.S_ISDIR(g.lstatns(path)["st_mode"])


def bounded_read(g, path):
    info = g.lstatns(path)
    if not stat.S_ISREG(info["st_mode"]) or not 0 < info["st_size"] <= MAX_FILE:
        raise ValueError("invalid file type or size")
    data = g.read_file(path)
    if len(data) != info["st_size"]:
        raise ValueError("file size mismatch")
    return data


def uninitialized_machine_id(g):
    path = "/etc/machine-id"
    if "machine-id" not in g.ls("/etc"):
        return True
    info = g.lstatns(path)
    if not stat.S_ISREG(info["st_mode"]) or info["st_size"] not in (0, 14):
        return False
    return g.read_file(path) in (b"", b"uninitialized\n")

def check_root(g):
    if not all(directory(g, p) for p in (
        "/etc", "/etc/ssh", "/etc/ssh/sshd_config.d", "/etc/systemd",
        "/etc/systemd/system", "/root", "/home"
    )):
        raise ValueError("unexpected directory layout")
    root_ssh_absent = ".ssh" not in g.ls("/root")
    home_empty = not g.ls("/home")
    return {
        "machine_id_uninitialized": uninitialized_machine_id(g),
        "accounts_locked": accounts_ok(bounded_read(g, "/etc/passwd"),
                                       bounded_read(g, "/etc/shadow")),
        "ssh_masks": all(
            stat.S_ISLNK(g.lstatns("/etc/systemd/system/" + n)["st_mode"])
            and g.readlink("/etc/systemd/system/" + n) == "/dev/null"
            for n in MASKS),
        "ssh_dropin": (set(g.ls("/etc/ssh/sshd_config.d")) == {"00-goreecloud.conf"}
                       and bounded_read(g, "/etc/ssh/sshd_config.d/00-goreecloud.conf") == SSH_POLICY),
        "host_key_names_absent": not any(n.startswith("ssh_host_") for n in g.ls("/etc/ssh")),
        "standard_enrollment_paths_empty": root_ssh_absent and home_empty,
        "root_ssh_absent": root_ssh_absent,
        "home_empty": home_empty,
    }


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def safe_image(value):
    path = Path(value).absolute()
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= MAX_IMAGE
            or path.resolve() != path):
        raise ValueError("expected bounded regular non-symlink image")
    return path


def inspect(path, report=lambda stage: None):
    # Report only fixed stage labels, never exception text or guest data.
    report("load-adapter")
    import guestfs
    report("create-appliance")
    g = guestfs.GuestFS(python_return_dict=True)
    try:
        report("configure-read-only-appliance")
        g.set_trace(False)
        g.set_verbose(False)
        g.set_backend("direct")
        g.set_network(False)
        g.set_memsize(1024)
        g.add_drive_opts(str(path), format="raw", readonly=True)
        report("launch-appliance")
        g.launch()
        report("detect-debian-root")
        roots = g.inspect_os()
        if len(roots) != 1 or g.inspect_get_distro(roots[0]) != "debian":
            raise ValueError("expected one Debian root")
        report("mount-root-read-only")
        g.mount_ro(roots[0], "/")
        report("check-root-policy")
        result = check_root(g)
        report("shutdown-appliance")
        g.umount_all()
        g.shutdown()
        return result
    finally:
        g.close()


def main():
    if len(sys.argv) != 2:
        return 2
    if any(os.environ.get(k) != v for k, v in {
        "GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "github-hosted",
        "RUNNER_OS": "Linux", "RUNNER_ARCH": "X64",
        "GITHUB_REPOSITORY": "GoreeCloud/server-os",
    }.items()):
        print("Refusing outside hosted image qualification", file=sys.stderr)
        return 2
    def stage(label):
        print("Image inspection stage: " + label, file=sys.stderr, flush=True)

    try:
        stage("validate-image-and-digest")
        path = safe_image(sys.argv[1])
        before = digest(path)
        checks = inspect(path, report=stage)
        stage("verify-image-unchanged")
        unchanged = before == digest(path)
        print(json.dumps({"schema": 1, "scope": "offline-core-image-policy",
                          "image_sha256": before, "image_unchanged": unchanged,
                          "checks": checks, "runtime_qualified": False}, sort_keys=True))
        return 0 if unchanged and all(checks.values()) else 1
    except (OSError, RuntimeError, ValueError, ImportError, KeyError, OverflowError):
        print("Image inspection refused or unavailable; no security qualification",
              file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
