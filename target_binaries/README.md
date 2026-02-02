# Target Firmware Binaries

Place victim firmware ELF files in this directory.

## Naming Convention

Use a consistent naming scheme for easy identification:
- `teamXX.elf` - Original firmware
- `teamXX_v2.elf` - Updated version
- `teamXX_patched.elf` - Patched version

## Storage

**Important:** Do not commit binary files to version control if they contain:
- Proprietary code
- Competition secrets
- Sensitive information

Consider adding `*.elf` to `.gitignore` if needed.

## Analysis

For each binary, run initial analysis:

```bash
# Quick scan
cargo run --release -p binary-analysis -- scan --file target_binaries/teamXX.elf

# Full analysis
cargo run --release -p binary-analysis -- parse --file target_binaries/teamXX.elf
cargo run --release -p binary-analysis -- strings --file target_binaries/teamXX.elf
```

Document findings in `docs/vulnerabilities.md`.
