use anyhow::Result;
use goblin::elf::Elf;
use serde::{Deserialize, Serialize};
use std::fs;
use tracing::{info, warn};

#[derive(Debug, Serialize, Deserialize)]
struct VulnerabilityReport {
    file: String,
    vulnerabilities: Vec<Vulnerability>,
}

#[derive(Debug, Serialize, Deserialize)]
struct Vulnerability {
    severity: String,
    category: String,
    description: String,
    details: String,
}

pub fn scan(file_path: &str, output_file: Option<&str>) -> Result<()> {
    info!("Scanning {} for vulnerabilities", file_path);

    let buffer = fs::read(file_path)?;
    let elf = Elf::parse(&buffer)?;

    let mut vulnerabilities = Vec::new();

    // Check for missing stack protection
    let has_canary = check_stack_canary(&elf, &buffer);
    if !has_canary {
        vulnerabilities.push(Vulnerability {
            severity: "HIGH".to_string(),
            category: "Stack Protection".to_string(),
            description: "No stack canary detected".to_string(),
            details: "Binary may be vulnerable to stack-based buffer overflows".to_string(),
        });
    }

    // Check for NX bit
    let has_nx = elf.program_headers.iter()
        .any(|ph| ph.p_type == goblin::elf::program_header::PT_GNU_STACK && !ph.is_executable());
    if !has_nx {
        vulnerabilities.push(Vulnerability {
            severity: "HIGH".to_string(),
            category: "Memory Protection".to_string(),
            description: "Stack is executable (no NX/DEP)".to_string(),
            details: "Shellcode can be executed from the stack".to_string(),
        });
    }

    // Check for PIE
    let is_pie = elf.header.e_type == goblin::elf::header::ET_DYN;
    if !is_pie {
        vulnerabilities.push(Vulnerability {
            severity: "MEDIUM".to_string(),
            category: "ASLR".to_string(),
            description: "Not compiled as PIE".to_string(),
            details: "Predictable memory addresses, easier to exploit".to_string(),
        });
    }

    // Check for dangerous functions
    let dangerous_funcs = vec!["gets", "strcpy", "strcat", "sprintf", "scanf"];
    for func in dangerous_funcs {
        if has_symbol(&elf, func) {
            vulnerabilities.push(Vulnerability {
                severity: "HIGH".to_string(),
                category: "Dangerous Functions".to_string(),
                description: format!("Uses dangerous function: {}", func),
                details: "Vulnerable to buffer overflows if not carefully used".to_string(),
            });
        }
    }

    // Check for format string functions
    let format_funcs = vec!["printf", "fprintf", "sprintf", "snprintf"];
    for func in format_funcs {
        if has_symbol(&elf, func) {
            warn!("Found format string function: {} (potential vulnerability)", func);
        }
    }

    // Check for writable and executable segments (very dangerous)
    for ph in &elf.program_headers {
        if ph.is_write() && ph.is_executable() {
            vulnerabilities.push(Vulnerability {
                severity: "CRITICAL".to_string(),
                category: "Memory Protection".to_string(),
                description: "Writable and executable memory segment".to_string(),
                details: format!("Segment at 0x{:x} is both writable and executable", ph.p_vaddr),
            });
        }
    }

    // Create report
    let report = VulnerabilityReport {
        file: file_path.to_string(),
        vulnerabilities,
    };

    // Print summary
    info!("\n=== Vulnerability Scan Results ===");
    info!("Total issues found: {}", report.vulnerabilities.len());
    
    let critical = report.vulnerabilities.iter().filter(|v| v.severity == "CRITICAL").count();
    let high = report.vulnerabilities.iter().filter(|v| v.severity == "HIGH").count();
    let medium = report.vulnerabilities.iter().filter(|v| v.severity == "MEDIUM").count();
    
    info!("  CRITICAL: {}", critical);
    info!("  HIGH: {}", high);
    info!("  MEDIUM: {}", medium);

    info!("\n=== Detailed Findings ===");
    for vuln in &report.vulnerabilities {
        info!("[{}] {} - {}", vuln.severity, vuln.category, vuln.description);
        info!("    {}", vuln.details);
    }

    // Save to file if specified
    if let Some(output) = output_file {
        let json = serde_json::to_string_pretty(&report)?;
        fs::write(output, json)?;
        info!("\nReport saved to: {}", output);
    }

    Ok(())
}

fn has_symbol(elf: &Elf, name: &str) -> bool {
    for sym in &elf.syms {
        if let Some(sym_name) = elf.strtab.get_at(sym.st_name) {
            if sym_name == name {
                return true;
            }
        }
    }
    false
}

fn check_stack_canary(elf: &Elf, _buffer: &[u8]) -> bool {
    // Check for stack_chk symbols
    has_symbol(elf, "__stack_chk_fail") || has_symbol(elf, "__stack_chk_guard")
}
