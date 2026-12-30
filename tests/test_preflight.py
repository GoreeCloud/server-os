import importlib.util
import os
from pathlib import Path
import shutil
import tempfile
import unittest
P = Path(__file__).resolve().parents[1]/"tools/preflight.py"
S = importlib.util.spec_from_file_location("preflight",P)
M = importlib.util.module_from_spec(S)
S.loader.exec_module(M)
class Tests(unittest.TestCase):
    def test_reviewed(self):
        self.assertEqual(M.check_recipe(M.CORE),[])
    def altered(self, change):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t)/"core"
            shutil.copytree(M.CORE,root,symlinks=True)
            change(root)
            self.assertTrue(M.check_recipe(root))
    def test_insecure_password(self):
        def change(root):
            p=root/"mkosi.conf"
            p.write_text(p.read_text().replace("hashed:!","hashed:"))
        self.altered(change)
    def test_unenrolled_image_cleanup_required(self):
        required = ["/etc/ssh/ssh_host_*", "/root/.ssh", "/home/*"]
        for pattern in required:
            with self.subTest(pattern=pattern):
                def change(root):
                    p=root/"mkosi.conf"
                    p.write_text(p.read_text().replace("RemoveFiles=" + ",".join(required),
                                                       "RemoveFiles=" + ",".join(x for x in required if x != pattern)))
                self.altered(change)
    def test_duplicate(self):
        def change(root):
            p=root/"mkosi.conf"
            p.write_text(p.read_text()+"Autologin=yes\n")
        self.altered(change)
    def test_override(self):
        self.altered(lambda root:(root/"mkosi.local.conf").touch())
    def test_mask(self):
        self.altered(lambda root:(root/"mkosi.extra/etc/systemd/system/ssh.service").unlink())
    def test_marker(self):
        self.altered(lambda root:(root/"mkosi.extra/usr/lib/goreecloud-server-os/release").write_text("other"))
    def test_unit_tampering(self):
        def change(root):
            p=root/"mkosi.extra/usr/lib/systemd/system/gc-os-boot-evidence.service"
            p.write_text(p.read_text().replace("NoNewPrivileges=yes", "NoNewPrivileges=no"))
        self.altered(change)
    def test_regular_symlink(self):
        def change(root):
            p=root/"mkosi.conf"
            outside=root.parent/"outside"
            p.rename(outside)
            p.symlink_to(outside)
        self.altered(change)
    def test_directory_symlink(self):
        def change(root):
            p=root/"mkosi.extra"
            outside=root.parent/"outside"
            p.rename(outside)
            p.symlink_to(outside, target_is_directory=True)
        self.altered(change)
    def test_extra_directory(self):
        self.altered(lambda root:(root/"mkosi.conf.d").mkdir())
    def test_fifo(self):
        def change(root):
            p=root/"mkosi.conf"
            p.unlink()
            os.mkfifo(p)
        self.altered(change)
    def test_unsafe_mode(self):
        self.altered(lambda root:(root/"mkosi.conf").chmod(0o666))
    def test_wrong_link(self):
        def change(root):
            p=root/"mkosi.extra/etc/systemd/system/ssh.socket"
            p.unlink()
            p.symlink_to("/dev/zero")
        self.altered(change)
    def test_root_symlink(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t)/"core"
            root.symlink_to(M.CORE, target_is_directory=True)
            self.assertTrue(M.check_recipe(root))
if __name__ == "__main__":
    unittest.main()
