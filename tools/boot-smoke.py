#!/usr/bin/env python3
"""Bounded, network-disabled UEFI marker smoke test; never an attestation."""
import hashlib
import json
from pathlib import Path
import re
import statistics
import shutil
import subprocess
import sys
import tempfile
import time

LIMIT = 4 * 1024 * 1024
SECONDS = 180
TRIALS = 3
BOOT_BUDGET_SECONDS = 120
IMAGE_BUDGET_BYTES = 2 * 1024**3
ALLOCATED_BUDGET_BYTES = 1536 * 1024**2
EXPECTED = {"schema": 1, "command": "status", "marker": "matching",
            "scope": "development-image-marker", "readiness": "unverified",
            "boot_integrity": None, "mutation": False}
PREFIX = re.compile(rb"^(?:\[\s*\d+(?:\.\d+)?\]\s*)?(?:gc-os\[\d+\]:\s*)?")

def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result

def marker_seen(data):
    if len(data) > LIMIT:
        return False
    for line in data.splitlines(keepends=True):
        if not line.endswith((b"\n", b"\r")):
            continue
        line = PREFIX.sub(b"", line.strip(), count=1)
        if not line.startswith(b"{") or len(line) > 512:
            continue
        try:
            obj = json.loads(line, object_pairs_hook=unique)
        except (ValueError, UnicodeError, RecursionError):
            continue
        if (isinstance(obj, dict) and obj == EXPECTED
                and all(type(obj[k]) is type(v) for k, v in EXPECTED.items())):
            return True
    return False

def digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()

def safe_file(value):
    p = Path(value).absolute()
    if not p.is_file() or p.is_symlink() or "," in str(p) or "\n" in str(p):
        raise ValueError("expected a regular file without QEMU option delimiters")
    return p

def observe_boot(image, code, variables):
    found = False
    elapsed = None
    with tempfile.TemporaryDirectory(prefix="gc-os-boot-") as tmp:
        t = Path(tmp)
        vars_copy = t / "vars.fd"
        shutil.copyfile(variables, vars_copy)
        with (t / "serial.log").open("w+b") as log:
            cmd = ["qemu-system-x86_64", "-machine", "q35,accel=tcg",
                   "-m", "2048", "-smp", "2", "-nic", "none",
                   "-display", "none", "-monitor", "none", "-serial", "stdio",
                   "-no-reboot",
                   "-drive", f"if=pflash,unit=0,format=raw,readonly=on,file={code}",
                   "-drive", f"if=pflash,unit=1,format=raw,file={vars_copy}",
                   "-drive", f"if=virtio,format=raw,snapshot=on,file={image}"]
            started = time.monotonic()
            with subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=log,
                                  stderr=subprocess.STDOUT) as guest:
                try:
                    deadline = time.monotonic() + SECONDS
                    while time.monotonic() < deadline:
                        if (t / "serial.log").stat().st_size > LIMIT:
                            break
                        with (t / "serial.log").open("rb") as read:
                            found = marker_seen(read.read(LIMIT + 1))
                        if found:
                            elapsed = time.monotonic() - started
                            break
                        if guest.poll() is not None:
                            break
                        time.sleep(1)
                finally:
                    if guest.poll() is None:
                        guest.terminate()
                        try:
                            guest.wait(timeout=5)
                        except subprocess.TimeoutExpired:
                            guest.kill()
                            guest.wait()
    return elapsed

def measurements(samples, logical, allocated):
    complete = len(samples) == TRIALS and all(
        type(v) in (int, float) and 0 < v <= SECONDS for v in samples)
    within = complete and max(samples) <= BOOT_BUDGET_SECONDS
    return {
        "trials": len(samples),
        "boot_to_marker_seconds": samples,
        "median_seconds": round(statistics.median(samples), 3) if complete else None,
        "max_seconds": max(samples) if complete else None,
        "image_logical_bytes": logical,
        "image_allocated_bytes": allocated,
        "budget": {"max_seconds": BOOT_BUDGET_SECONDS,
                   "logical_bytes": IMAGE_BUDGET_BYTES,
                   "allocated_bytes": ALLOCATED_BUDGET_BYTES},
        "development_budget_pass": bool(within and
             0 < logical <= IMAGE_BUDGET_BYTES and
             0 < allocated <= ALLOCATED_BUDGET_BYTES),
        "guest_ram_mib": 2048, "guest_vcpu": 2, "accelerator": "tcg",
        "release_optimization_qualified": False,
    }

def boot(image, code, variables):
    before = digest(image)
    info = image.stat()
    samples = []
    unchanged = True
    for _ in range(TRIALS):
        elapsed = observe_boot(image, code, variables)
        samples.append(round(elapsed, 3) if elapsed is not None else None)
        unchanged = unchanged and before == digest(image)
        if elapsed is None or not unchanged:
            break
    result = measurements(samples, info.st_size, info.st_blocks * 512)
    found = len(samples) == TRIALS and all(v is not None for v in samples)
    print(json.dumps({"schema": 2, "image_sha256": before,
                      "image_unchanged": unchanged, "serial_marker_seen": found,
                      "network": "none", "firmware": "UEFI",
                      "attestation": False, "readiness": "unverified",
                      "measurements": result}, sort_keys=True))
    return 0 if found and unchanged and result["development_budget_pass"] else 1

def main():
    if len(sys.argv) != 4:
        print("usage: boot-smoke.py IMAGE OVMF_CODE OVMF_VARS", file=sys.stderr)
        return 2
    try:
        return boot(*(safe_file(x) for x in sys.argv[1:]))
    except (OSError, ValueError) as e:
        print("boot smoke failed: " + type(e).__name__, file=sys.stderr)
        return 1

if __name__ == "__main__":
    raise SystemExit(main())
