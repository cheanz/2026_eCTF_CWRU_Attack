use anyhow::{Context, Result};
use capstone::prelude::*;
use goblin::elf::Elf;
use std::fs;
use tracing::{info, warn};

pub fn disassemble(
    file_path: &str,
    symbol: Option<&str>,
    address: Option<&str>,
    count: usize,
) -> Result<()> {
    let buffer = fs::read(file_path)?;
    let elf = Elf::parse(&buffer)?;

    // Determine architecture
    let (arch, mode) = match elf.header.e_machine {
        0x3E => (Arch::X86, Mode::Mode64), // x86-64
        0x03 => (Arch::X86, Mode::Mode32), // x86
        0x28 => (Arch::ARM, Mode::Arm),    // ARM
        0xB7 => (Arch::ARM64, Mode::Arm),  // AArch64
        _ => {
            warn!("Unsupported architecture: 0x{:x}", elf.header.e_machine);
            return Ok(());
        }
    };

    let cs = Capstone::new()
        .x86()
        .mode(arch_mode::Mode::Mode64)
        .detail(true)
        .build()
        .context("Failed to create Capstone instance")?;

    // Find start address
    let start_addr = if let Some(sym_name) = symbol {
        find_symbol_address(&elf, sym_name)
            .ok_or_else(|| anyhow::anyhow!("Symbol not found: {}", sym_name))?
    } else if let Some(addr_str) = address {
        u64::from_str_radix(addr_str.trim_start_matches("0x"), 16)?
    } else {
        elf.entry
    };

    info!("Disassembling from address: 0x{:x}", start_addr);

    // Find section containing this address
    let section = elf.section_headers.iter()
        .find(|sh| start_addr >= sh.sh_addr && start_addr < sh.sh_addr + sh.sh_size)
        .context("Address not found in any section")?;

    let offset = (start_addr - section.sh_addr) as usize;
    let section_data = &buffer[section.sh_offset as usize..(section.sh_offset + section.sh_size) as usize];
    let code = &section_data[offset..];

    // Disassemble
    match cs.disasm_count(code, start_addr, count) {
        Ok(insns) => {
            info!("\n=== Disassembly ===");
            for insn in insns.iter() {
                info!("0x{:x}:  {:16}  {}", 
                    insn.address(),
                    insn.bytes().iter().map(|b| format!("{:02x}", b)).collect::<String>(),
                    format!("{} {}", insn.mnemonic().unwrap_or(""), insn.op_str().unwrap_or(""))
                );
            }
        }
        Err(e) => {
            warn!("Disassembly error: {}", e);
        }
    }

    Ok(())
}

fn find_symbol_address(elf: &Elf, name: &str) -> Option<u64> {
    for sym in &elf.syms {
        if let Some(sym_name) = elf.strtab.get_at(sym.st_name) {
            if sym_name == name {
                return Some(sym.st_value);
            }
        }
    }
    None
}
