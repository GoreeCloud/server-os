#!/usr/bin/env bash
# Only the disposable GitHub-hosted AMD64 workflow may run this.
set -euo pipefail
umask 077
if [[ ${GITHUB_ACTIONS:-} != true || ${RUNNER_ENVIRONMENT:-} != github-hosted ||
      ${RUNNER_OS:-} != Linux || ${RUNNER_ARCH:-} != X64 ||
      ${GITHUB_REPOSITORY:-} != GoreeCloud/server-os ]]; then
    echo "Refusing: not the authorized hosted image qualification context" >&2
    exit 2
fi
: "${RUNNER_TEMP:?}"
work=$(mktemp -d "$RUNNER_TEMP/gc-os-build.XXXXXX")
src=$PWD
git rev-parse HEAD
test "$(uname -m)" = x86_64
test "$(df -Pk "$work" | awk 'NR==2 {print $4}')" -ge 8388608
sudo -n apt-get update -qq
sudo -n apt-get install -y --no-install-recommends \
    debian-archive-keyring systemd-container systemd-ukify systemd-boot-efi systemd-boot \
    python3-pefile python3-guestfs qemu-system-x86 ovmf dosfstools mtools e2fsprogs \
    btrfs-progs zstd uidmap ca-certificates curl git
command -v bootctl >/dev/null
bootctl --version | head -1
systemd-repart --version | head -1
qemu-system-x86_64 --version | head -1
dpkg-query -W -f='${Package} ${Version}\n' systemd systemd-ukify qemu-system-x86 ovmf debian-archive-keyring python3-guestfs libguestfs0t64

# Bootstrap the trixie keys through the Ubuntu-provided Debian bookworm trust
# anchor and authenticated APT package metadata, never via an unsigned import.
mkdir "$work/lists" "$work/debs"
printf '%s\n' 'deb [signed-by=/usr/share/keyrings/debian-archive-keyring.gpg] https://deb.debian.org/debian bookworm main' > "$work/bookworm.list"
apt_scope=(-o "Dir::Etc::sourcelist=$work/bookworm.list" -o Dir::Etc::sourceparts=- \
           -o "Dir::State::lists=$work/lists" -o Acquire::AllowInsecureRepositories=false \
           -o APT::Get::AllowUnauthenticated=false)
sudo -n apt-get "${apt_scope[@]}" update -qq
(
    cd "$work/debs"
    apt-get "${apt_scope[@]}" download 'debian-archive-keyring=2023.3+deb12u2'
)
keydeb="$work/debs/debian-archive-keyring_2023.3+deb12u2_all.deb"
test "$(dpkg-deb -f "$keydeb" Package)" = debian-archive-keyring
test "$(dpkg-deb -f "$keydeb" Version)" = 2023.3+deb12u2
sha256sum "$keydeb"
dpkg-deb -x "$keydeb" "$work/keyring"
sudo -n install -m 0644 "$work/keyring/usr/share/keyrings/debian-archive-keyring.gpg" \
    /usr/share/keyrings/debian-archive-keyring.gpg
# This modifies only the disposable runner keyring, not any production host.
mkdir "$work/trixie-lists"
printf '%s\n' 'deb [signed-by=/usr/share/keyrings/debian-archive-keyring.gpg] https://deb.debian.org/debian trixie main' \
    > "$work/trixie.list"
sudo -n apt-get -o "Dir::Etc::sourcelist=$work/trixie.list" -o Dir::Etc::sourceparts=- \
    -o "Dir::State::lists=$work/trixie-lists" -o Acquire::AllowInsecureRepositories=false \
    -o APT::Get::AllowUnauthenticated=false update -qq
echo "Authenticated Debian trixie APT metadata"

# Exact reviewed upstream tag and commit; GitHub's verification is recorded
# but not represented as independent verification of the maintainer's key.
tag=ebd488899176524f08c3767cdea3224db0016c34
commit=84af20892b61c8e177e391f997ded8b4cb5514f2
git init -q "$work/mkosi"
git -C "$work/mkosi" fetch -q --depth 1 https://github.com/systemd/mkosi.git refs/tags/v26:refs/tags/v26
test "$(git -C "$work/mkosi" rev-parse v26)" = "$tag"
test "$(git -C "$work/mkosi" rev-parse 'v26^{commit}')" = "$commit"
curl -fsSL --max-time 30 "https://api.github.com/repos/systemd/mkosi/git/tags/$tag" > "$work/tag.json"
python3 - "$work/tag.json" "$commit" <<'PY'
import json,sys
x=json.load(open(sys.argv[1]))
assert x["tag"] == "v26" and x["object"]["sha"] == sys.argv[2]
assert x["verification"]["verified"] is True and x["verification"]["reason"] == "valid"
print("Pinned mkosi v26 tag: provider verification valid")
PY
git -C "$work/mkosi" checkout -q --detach "$commit"
export PYTHONPATH="$work/mkosi"
python3 -m mkosi --version
python3 tools/preflight.py recipe
python3 tools/stage-core.py > "$work/stage.json"
stage=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["stage"])' "$work/stage.json")
mkdir "$work/output"
args=(--directory="$stage" --output-directory="$work/output" --mirror=https://deb.debian.org \
      --repository-key-check=yes --repository-key-fetch=no --secure-boot=no)
python3 -m mkosi "${args[@]}" summary > "$work/summary.txt"
echo "Pinned mkosi parsed the staged recipe"
# Root is used only within this disposable runner. No secrets, production
# mounts, published ports or artifact upload are used. No signature bypass.
sudo -n env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root PYTHONPATH="$work/mkosi" \
    /usr/bin/python3 -m mkosi "${args[@]}" build
image="$work/output/goreecloud-server-os-core.raw"
test -f "$image" && test ! -L "$image"
test -r "$image"
sha256sum "$image"
cd "$src"
# Supermin may be unable to read Ubuntu's root-only host kernel. On this
# disposable runner, use a private byte-for-byte copy instead of changing
# /boot permissions or running the guest inspection with root privileges.
kernel_version=$(uname -r)
kernel="/boot/vmlinuz-$kernel_version"
modules="/lib/modules/$kernel_version"
test -d "$modules"
sudo -n test -f "$kernel"
if [[ -r "$kernel" ]]; then
    echo "Appliance host kernel readable"
else
    echo "Appliance host kernel not readable; using private runner copy"
fi
kernel_copy="$work/vmlinuz-$kernel_version"
sudo -n install -m 0400 -o "$(id -u)" -g "$(id -g)" "$kernel" "$kernel_copy"
sudo -n cmp -s "$kernel" "$kernel_copy"
test -r "$kernel_copy" && test ! -L "$kernel_copy"
sha256sum "$kernel_copy"
# Unprivileged, network-disabled appliance; fail closed if unavailable.
# https://libguestfs.org/supermin.1.html (kernel selection environment variables)
timeout 300s env -u PYTHONPATH LIBGUESTFS_BACKEND_SETTINGS=force_tcg \
    SUPERMIN_KERNEL="$kernel_copy" SUPERMIN_MODULES="$modules" \
    SUPERMIN_KERNEL_VERSION="$kernel_version" /usr/bin/python3 tools/image-audit.py "$image"
python3 tools/boot-smoke.py "$image" /usr/share/OVMF/OVMF_CODE_4M.fd /usr/share/OVMF/OVMF_VARS_4M.fd
