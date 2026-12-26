# Contributing to LANLAB

Thank you for your interest in contributing to **LANLAB**!

## Design Principles

1. **ISP-Agnostic**: Never hardcode ISP names, router models, proprietary CPE endpoints, or assumed subnets.
2. **Technical Honesty**: Never fake a successful network operation or hide OS/topology limitations.
3. **Safety First**: Keep passive inspection and isolated lab experiments as the default; never add ARP spoofing or credential capture.
4. **Testability**: Pure parsers and unit tests must run without elevated privileges or a live network.

## Development Workflow

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-targets
```

Please open an issue before starting large architectural changes, and use the pull request template when submitting changes.
