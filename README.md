# GoreeCloud Server OS

Document revision: rev.3 | Edition: 0.1 (planning) | Last edited: 2026-12-28T14:18:12+00:00 | Authority: GoreeCloud founder | Status: unqualified development foundation

Native, open-source headless Linux server distribution for self-hosting and infrastructure. I build a minimal Debian-based image, signed atomic updates, independent recovery, Rust management engine and premium remote console. The draft foundation includes a read-only Rust CLI and an offline-validated Debian trixie AMD64 mkosi recipe. A real unsigned AMD64 image and isolated UEFI marker boot were observed in hosted CI; no secure enrollment, signed boot, installer, production deployment or OS release is qualified. The draft adds read-only completed-image policy inspection; real-image inspection awaits hosted evidence. ARM64 is planned, not tested. Source is Apache-2.0; upstream package obligations require separate review. See [Image foundation](docs/IMAGE-FOUNDATION.md) for prerequisites and limits.

[Roadmap](docs/ROADMAP.md) | [Features](docs/FEATURES.md) | [Objectives](docs/OBJECTIVES.md) | [License](LICENSE)
