# MITRE eCTF 2026 - CWRU Attack Framework

Automated attack framework for analyzing and exploiting eCTF 2026 firmware binaries.

## Architecture

- **protocols/** - C-compatible packet definitions and protocol logic
- **crates/exploit-client/** - Main CLI tool for running attacks
- **crates/fuzzer/** - Serial port fuzzer for discovering vulnerabilities
- **crates/side-channel/** - Power/timing analysis tools
- **crates/binary-analysis/** - Static analysis and reverse engineering utilities
- **scripts/** - Python automation and analysis scripts
- **configs/** - Target firmware configurations
- **results/** - Attack outputs and findings
- **target_binaries/** - Store victim firmware files here

## Quick Start

```bash
# Build all tools
cargo build --release

# Run exploit client
cargo run --release -p exploit-client -- --help

# Run fuzzer on a target
cargo run --release -p fuzzer -- --config configs/targets.yaml --target team01

# Batch attack all targets
python scripts/orchestrator.py --config configs/targets.yaml
```

## Target Configuration

Edit `configs/targets.yaml` to add firmware targets:

```yaml
targets:
  - id: team01
    serial_port: COM3
    ip: 192.168.1.100
    firmware: target_binaries/team01.elf
```

## Attack Workflow

1. **Static Analysis** - Analyze firmware with binary-analysis crate
2. **Fuzzing** - Discover vulnerabilities with fuzzer
3. **Exploit Development** - Write exploit modules in exploit-client
4. **Automation** - Batch run attacks with orchestrator.py
5. **Documentation** - Record findings in docs/vulnerabilities.md

## Notes

- Target serial ports and IPs tracked in configs/targets.yaml
- All attack results logged to results/ directory
- See docs/ for detailed vulnerability analysis
