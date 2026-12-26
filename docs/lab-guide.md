# Isolated Research Lab Guide

## Quick Loopback Verification (macOS)

Run the built-in loopback benchmark from the TUI (`6 Lab` -> `ENTER`) or CLI:

```bash
cargo run -- --lab-demo
```

This transfers a TCP payload over `127.0.0.1` without shaping, then repeats the transfer through LANLAB's `TokenBucket` limiter and reports the measured bitrates and error percentage.

## Future Linux Router VM Lab Topology

```text
                Internet
                   |
                Router
                   |
              Linux Router VM
                /       \
               /         \
        Client VM      Target VM
```

In a multi-VM lab, a Linux Router VM can enforce `tc` (HTB/netem) on forwarded packets while Client and Target VMs measure end-to-end throughput.
