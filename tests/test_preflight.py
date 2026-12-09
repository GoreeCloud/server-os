import importlib.util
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
if __name__ == "__main__":
    unittest.main()
