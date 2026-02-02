# Attack Playbook

Step-by-step guide for analyzing and attacking new targets.

## Phase 1: Reconnaissance

### 1.1 Obtain Target Firmware
- Source from competition organizers or extracted from device
- Place in `target_binaries/` directory
- Document source and version

### 1.2 Initial Static Analysis
```bash
# Parse ELF structure
cargo run --release -p binary-analysis -- parse --file target_binaries/teamXX.elf

# Scan for vulnerabilities
cargo run --release -p binary-analysis -- scan --file target_binaries/teamXX.elf --output results/teamXX_scan.json

# Extract strings
cargo run --release -p binary-analysis -- strings --file target_binaries/teamXX.elf
```

### 1.3 Identify Security Features
- [ ] Stack canaries present?
- [ ] NX/DEP enabled?
- [ ] PIE/ASLR enabled?
- [ ] Dangerous functions used?

## Phase 2: Protocol Analysis

### 2.1 Test Connectivity
```bash
cargo run --release -p exploit-client -- ping --port COM3
```

### 2.2 Document Protocol
- Packet structure
- Command formats
- Authentication mechanism
- Error handling

## Phase 3: Vulnerability Discovery

### 3.1 Automated Fuzzing
```bash
# Run fuzzer for 1000 iterations
cargo run --release -p fuzzer -- --config configs/targets.yaml --target teamXX --iterations 1000
```

### 3.2 Side-Channel Analysis
```bash
# Timing analysis
cargo run --release -p side-channel -- timing --port COM3 --samples 1000 --output results/teamXX_timing.csv

# Plot results
python scripts/plotting/timing_plot.py --timing results/teamXX_timing.csv
```

### 3.3 Manual Testing
- Test boundary conditions
- Malformed inputs
- Authentication bypass attempts
- Race conditions

## Phase 4: Exploit Development

### 4.1 Develop Proof-of-Concept
Create custom exploit in `crates/exploit-client/src/commands/`

### 4.2 Test Exploit
```bash
cargo run --release -p exploit-client -- overflow --port COM3 --offset 264
```

### 4.3 Refine and Optimize
- Adjust offsets
- Improve reliability
- Test on multiple boots

## Phase 5: Automation

### 5.1 Update Configuration
Add target to `configs/targets.yaml`

### 5.2 Run Automated Campaign
```bash
python scripts/orchestrator.py --config configs/targets.yaml --target teamXX
```

### 5.3 Generate Report
```bash
python scripts/report_generator.py --results results --output results/report.txt
```

## Phase 6: Documentation

### 6.1 Document Vulnerability
Update `docs/vulnerabilities.md` with:
- Technical details
- Exploitation steps
- Working payload
- Screenshots/logs

### 6.2 Prepare Submission
- Clean up exploit code
- Write clear documentation
- Test reproducibility
- Package for submission

## Common Pitfalls

1. **Serial Port Issues**: Check permissions (Linux: add user to dialout group)
2. **Timing Sensitivity**: Add delays between packets if target is slow
3. **Endianness**: Verify target architecture (ARM is often little-endian)
4. **ASLR**: If PIE is enabled, need info leak or brute force

## Useful Commands

```bash
# Build all tools
cargo build --release

# Check serial ports (Windows)
mode

# Check serial ports (Linux)
ls /dev/ttyUSB*

# Monitor serial port
# Linux: screen /dev/ttyUSB0 115200
# Windows: Use PuTTY or TeraTerm

# Hex dump payload
xxd payload.bin

# Disassemble specific function
cargo run --release -p binary-analysis -- disassemble --file target.elf --symbol main --count 100
```

## Resources

- [Buffer Overflow Tutorial](https://example.com)
- [Format String Vulnerabilities](https://example.com)
- [ARM Assembly Reference](https://example.com)
- [eCTF Rules and Guidelines](https://example.com)
