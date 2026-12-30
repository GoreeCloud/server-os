import contextlib
import importlib.util
import io
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest.mock import patch, MagicMock
import sys

P = Path(__file__).resolve().parents[1] / "tools/image-audit.py"
S = importlib.util.spec_from_file_location("image_audit", P)
M = importlib.util.module_from_spec(S)
S.loader.exec_module(M)

PASSWD = b"root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
SHADOW = b"root:!:1:0:99999:7:::\ndaemon:*:1:0:99999:7:::\n"

class Fixture:
    def __init__(self):
        self.files = {"/etc/passwd": PASSWD, "/etc/shadow": SHADOW,
                      "/etc/ssh/sshd_config.d/00-goreecloud.conf": M.SSH_POLICY}
        self.links = {"/etc/systemd/system/" + n: "/dev/null" for n in M.MASKS}
        self.dirs = {"/etc": [], "/etc/ssh": ["sshd_config", "sshd_config.d"],
                     "/etc/ssh/sshd_config.d": ["00-goreecloud.conf"],
                     "/etc/systemd": [], "/etc/systemd/system": [],
                     "/root": [], "/home": []}
    def lstatns(self, path):
        if path in self.files:
            return {"st_mode": stat.S_IFREG, "st_size": len(self.files[path])}
        if path in self.links:
            return {"st_mode": stat.S_IFLNK}
        if path in self.dirs:
            return {"st_mode": stat.S_IFDIR}
        raise RuntimeError("fixture missing")
    def read_file(self, path):
        return self.files[path]
    def ls(self, path):
        return self.dirs[path]
    def readlink(self, path):
        return self.links[path]

class AuditTests(unittest.TestCase):
    def test_baseline(self):
        self.assertTrue(all(M.check_root(Fixture()).values()))
    def test_machine_identity_uninitialized(self):
        g = Fixture()
        g.dirs["/etc"].append("machine-id")
        for value in (b"", b"uninitialized\n"):
            g.files["/etc/machine-id"] = value
            self.assertTrue(M.check_root(g)["machine_id_uninitialized"])

    def test_machine_identity_preassigned(self):
        g = Fixture()
        g.dirs["/etc"].append("machine-id")
        g.files["/etc/machine-id"] = b"0123456789abcdef0123456789abcdef\n"
        self.assertFalse(M.check_root(g)["machine_id_uninitialized"])

    def test_machine_identity_link_refused(self):
        g = Fixture()
        g.dirs["/etc"].append("machine-id")
        g.links["/etc/machine-id"] = "/other"
        self.assertFalse(M.check_root(g)["machine_id_uninitialized"])

    def package_fixture(self):
        names = ["systemd", "linux-image-amd64", "openssh-server", "systemd-boot",
                 "systemd-ukify", "dracut", "dbus", "iproute2"]
        return "\n\n".join(f"Package: {n}\nStatus: install ok installed\n"
                            "Architecture: amd64\nVersion: 1:2.0-1\n"
                            "Description: synthetic\n continued"
                            for n in names).encode()

    def test_package_inventory(self):
        result = M.package_inventory(self.package_fixture())
        self.assertEqual(len(result), 8)
        self.assertEqual(result[0]["name"], "dbus")
        self.assertEqual(result[0]["source_version"], "1:2.0-1")

    def test_package_source_version(self):
        raw = self.package_fixture().replace(b"Package: systemd\n",
                         b"Package: systemd\nSource: systemd (257.1-1)\n")
        r = next(x for x in M.package_inventory(raw) if x["name"] == "systemd")
        self.assertEqual(r["source_version"], "257.1-1")

    def test_package_duplicate(self):
        with self.assertRaises(ValueError):
            M.package_inventory(self.package_fixture() + b"\n\n" + self.package_fixture())

    def test_package_invalid_status(self):
        with self.assertRaises(ValueError):
            M.package_inventory(self.package_fixture().replace(b"ok installed", b"ok unpacked"))

    def test_package_unexpected_arch(self):
        with self.assertRaises(ValueError):
            M.package_inventory(self.package_fixture().replace(b"amd64", b"arm64"))

    def test_package_missing_required(self):
        with self.assertRaises(ValueError):
            M.package_inventory(self.package_fixture().replace(b"Package: systemd\n", b"Package: other\n"))

    def test_package_malformed_identifier(self):
        with self.assertRaises(ValueError):
            M.package_inventory(self.package_fixture().replace(b"1:2.0-1", b"invalid version"))

    def test_package_db_size(self):
        with self.assertRaises(ValueError):
            M.package_inventory(b"x" * (M.MAX_PACKAGE_DB + 1))

    def test_blank_password(self):
        self.assertFalse(M.accounts_ok(PASSWD, SHADOW.replace(b"root:!:", b"root::")))
    def test_hash_password(self):
        self.assertFalse(M.accounts_ok(PASSWD, SHADOW.replace(b"root:!:", b"root:hash:")))
    def test_extra_uid_zero(self):
        self.assertFalse(M.accounts_ok(PASSWD.replace(b"daemon:x:1:", b"daemon:x:0:"), SHADOW))
    def test_user_account(self):
        self.assertFalse(M.accounts_ok(PASSWD.replace(b"daemon:x:1:", b"daemon:x:1000:"), SHADOW))
    def test_duplicate_account(self):
        with self.assertRaises(ValueError):
            M.accounts_ok(PASSWD + PASSWD, SHADOW)
    def test_missing_shadow_account(self):
        self.assertFalse(M.accounts_ok(PASSWD, SHADOW.splitlines()[0]))
    def test_wrong_mask(self):
        g = Fixture()
        g.links["/etc/systemd/system/ssh.service"] = "/bad"
        self.assertFalse(M.check_root(g)["ssh_masks"])
    def test_extra_dropin(self):
        g = Fixture()
        g.dirs["/etc/ssh/sshd_config.d"].append("01-unsafe.conf")
        self.assertFalse(M.check_root(g)["ssh_dropin"])
    def test_host_key(self):
        g = Fixture()
        g.dirs["/etc/ssh"].append("ssh_host_ed25519_key")
        self.assertFalse(M.check_root(g)["host_key_names_absent"])
    def test_enrollment(self):
        g = Fixture()
        g.dirs["/root"].append(".ssh")
        checks = M.check_root(g)
        self.assertFalse(checks["standard_enrollment_paths_empty"])
        self.assertFalse(checks["root_ssh_absent"])
        self.assertTrue(checks["home_empty"])
    def test_home_enrollment(self):
        g = Fixture()
        g.dirs["/home"].append(".unexpected")
        checks = M.check_root(g)
        self.assertFalse(checks["standard_enrollment_paths_empty"])
        self.assertTrue(checks["root_ssh_absent"])
        self.assertFalse(checks["home_empty"])
    def test_large_file(self):
        g = Fixture()
        g.files["/etc/shadow"] = b"x" * (M.MAX_FILE + 1)
        with self.assertRaises(ValueError):
            M.check_root(g)
    def test_adapter_readonly_and_no_network(self):
        g = MagicMock()
        g.inspect_os.return_value = ["/dev/sda2"]
        g.inspect_get_distro.return_value = "debian"
        module = MagicMock()
        module.GuestFS.return_value = g
        with patch.dict(sys.modules, {"guestfs": module}), patch.object(M, "check_root", return_value={"ok": True}):
            self.assertEqual(M.inspect(Path("/test.raw")), {"ok": True})
        g.set_network.assert_called_once_with(False)
        g.set_trace.assert_called_once_with(False)
        g.add_drive_opts.assert_called_once_with("/test.raw", format="raw", readonly=True)
        g.mount_ro.assert_called_once_with("/dev/sda2", "/")
        g.close.assert_called_once_with()

    def test_adapter_refuses_multiple_roots_and_closes(self):
        g = MagicMock()
        g.inspect_os.return_value = ["/dev/sda1", "/dev/sda2"]
        module = MagicMock()
        module.GuestFS.return_value = g
        with patch.dict(sys.modules, {"guestfs": module}):
            with self.assertRaises(ValueError):
                M.inspect(Path("/test.raw"))
        g.mount_ro.assert_not_called()
        g.close.assert_called_once_with()

    def test_failed_stage_is_reported_without_guest_or_api_details(self):
        g = MagicMock()
        g.launch.side_effect = RuntimeError("synthetic sensitive API detail")
        module = MagicMock()
        module.GuestFS.return_value = g
        hosted = {"GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "github-hosted",
                  "RUNNER_OS": "Linux", "RUNNER_ARCH": "X64",
                  "GITHUB_REPOSITORY": "GoreeCloud/server-os"}
        with tempfile.TemporaryDirectory() as d:
            image = Path(d) / "fixture.raw"
            image.write_bytes(b"synthetic non-image")
            stdout, stderr = io.StringIO(), io.StringIO()
            with patch.dict(sys.modules, {"guestfs": module}), patch.dict(os.environ, hosted), \
                 patch.object(sys, "argv", ["image-audit.py", str(image)]), \
                 contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                self.assertEqual(M.main(), 1)
            self.assertEqual(stdout.getvalue(), "")
            self.assertIn("Image inspection stage: launch-appliance", stderr.getvalue())
            self.assertNotIn("detect-debian-root", stderr.getvalue())
            self.assertNotIn("synthetic sensitive API detail", stderr.getvalue())
            self.assertNotIn(str(image), stderr.getvalue())
            self.assertIn("no security qualification", stderr.getvalue())
            g.close.assert_called_once_with()
            g.mount_ro.assert_not_called()

    def test_stage_labels_on_success_preserve_read_only_policy(self):
        g = MagicMock()
        g.inspect_os.return_value = ["/dev/sda2"]
        g.inspect_get_distro.return_value = "debian"
        module = MagicMock()
        module.GuestFS.return_value = g
        stages = []
        with patch.dict(sys.modules, {"guestfs": module}), patch.object(M, "check_root", return_value={"ok": True}):
            self.assertEqual(M.inspect(Path("/test.raw"), report=stages.append), {"ok": True})
        self.assertEqual(stages, ["load-adapter", "create-appliance", "configure-read-only-appliance",
                                  "launch-appliance", "detect-debian-root", "mount-root-read-only",
                                  "check-root-policy", "shutdown-appliance"])
        g.set_network.assert_called_once_with(False)
        g.add_drive_opts.assert_called_once_with("/test.raw", format="raw", readonly=True)

    def test_symlink_image(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "file"
            p.write_bytes(b"x")
            l = Path(d) / "link"
            l.symlink_to(p)
            with self.assertRaises(ValueError):
                M.safe_image(l)

if __name__ == "__main__":
    unittest.main()
