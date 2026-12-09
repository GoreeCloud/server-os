#!/usr/bin/env python3
"""Stage a fresh, isolated recipe; never builds an image or invokes root."""
import hashlib
import json
from pathlib import Path
import shutil
import sys
import tempfile
from preflight import CORE, ROOT, check_recipe

def main():
    if len(sys.argv) != 1:
        print("usage: python3 tools/stage-core.py", file=sys.stderr)
        return 2
    errors = check_recipe(CORE)
    if errors:
        print(json.dumps({"error":errors}),file=sys.stderr)
        return 1
    binary = ROOT/"target/release/gc-os"
    if binary.is_symlink() or not binary.is_file():
        print("Build gc-os with cargo build --release --locked --offline first",file=sys.stderr)
        return 1
    data = binary.read_bytes()
    if len(data) < 64 or data[:6] != b"\x7fELF\x02\x01" or data[18:20] != b"\x3e\x00":
        print("Expected an AMD64 ELF executable",file=sys.stderr)
        return 1
    stage = Path(tempfile.mkdtemp(prefix="gc-os-core-"))
    recipe = stage/"recipe"
    shutil.copytree(CORE,recipe,symlinks=True)
    dest = recipe/"mkosi.extra/usr/bin/gc-os"
    dest.parent.mkdir(parents=True)
    dest.write_bytes(data)
    dest.chmod(0o755)
    print(json.dumps({"schema":1,"stage":str(recipe),"binary_sha256":hashlib.sha256(data).hexdigest(),"image_built":False,"boot_verified":False,"note":"Unqualified staging tree; no build or boot executed"}))
    return 0
if __name__ == "__main__":
    raise SystemExit(main())
