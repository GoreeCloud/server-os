# Objectives

Document revision: rev.1 | Edition: 0.1 (planning) | Last edited: 2026-12-09T02:01:15-06:00 | Authority: GoreeCloud founder | Status: planning only

I build a first-party server OS with Debian Stable, Linux LTS, systemd, mkosi and Rust; evaluate signed systemd-sysupdate deployments and verified boot in disposable QEMU. Separate immutable OS from writable data; qualify config migration and independent database recovery. Use native web/CLI/SSH/API management, least privilege, private admin access, no default credentials, optional telemetry off by default, no paywalls. Compare Debian, CoreOS, Talos, Flatcar, MicroOS, Proxmox, TrueNAS and Cockpit. Regression objectives: repeated rollback, schema compatibility, network lockout, power loss, data restoration. Audit upstream revisions, licensing and security before adoption. First-party Apache-2.0; upstream licenses preserved. No production install or release is claimed.
