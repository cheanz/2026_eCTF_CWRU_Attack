use anyhow::{Context, Result};
use goblin::elf::Elf;
use std::fs;
use tracing::info;

pub fn parse(file_path: &str) -> Result<()> {
    info!("Parsing ELF file: {}", file_path);

    let buffer = fs::read(file_path).context("Failed to read file")?;
    let elf = Elf::parse(&buffer).context("Failed to parse ELF")?;

    info!("\n=== ELF Header ===");
    info!("Entry point: 0x{:x}", elf.entry);
    info!("Architecture: {:?}", elf.header.e_machine);
    info!("Type: {:?}", elf.header.e_type);

    info!("\n=== Program Headers ===");
    for (i, ph) in elf.program_headers.iter().enumerate() {
        info!("  [{}] Type: {:?}", i, ph.p_type);
        info!("      VAddr: 0x{:x}, Size: 0x{:x}", ph.p_vaddr, ph.p_memsz);
        info!("      Flags: 0x{:x} (R:{} W:{} X:{})",
            ph.p_flags,
            ph.is_read(),
            ph.is_write(),
            ph.is_executable()
        );
    }

    info!("\n=== Section Headers ===");
    for (name, section) in &elf.section_headers.iter().zip(elf.shdr_strtab.iter()).collect::<Vec<_>>() {
        let (sh, name) = name;
        info!("  {} - Addr: 0x{:x}, Size: 0x{:x}", name, sh.sh_addr, sh.sh_size);
    }

    info!("\n=== Symbols ===");
    for sym in &elf.syms {
        if sym.st_name != 0 {
            if let Some(name) = elf.strtab.get_at(sym.st_name) {
                if sym.st_value != 0 {
                    info!("  0x{:x}: {}", sym.st_value, name);
                }
            }
        }
    }

    // Check security features
    info!("\n=== Security Features ===");
    let has_nx = elf.program_headers.iter()
        .any(|ph| ph.p_type == goblin::elf::program_header::PT_GNU_STACK);
    info!("  NX/DEP (non-executable stack): {}", if has_nx { "YES" } else { "NO" });

    let is_pie = elf.header.e_type == goblin::elf::header::ET_DYN;
    info!("  PIE (Position Independent): {}", if is_pie { "YES" } else { "NO" });

    Ok(())
}

pub fn find_strings(file_path: &str, min_length: usize) -> Result<()> {
    info!("Finding strings in: {} (min length: {})", file_path, min_length);

    let buffer = fs::read(file_path)?;
    let mut current_string = Vec::new();
    let mut found_strings = Vec::new();

    for &byte in &buffer {
        if byte.is_ascii_graphic() || byte == b' ' {
            current_string.push(byte);
        } else {
            if current_string.len() >= min_length {
                found_strings.push(String::from_utf8_lossy(&current_string).to_string());
            }
            current_string.clear();
        }
    }

    // Print interesting strings
    info!("\n=== Interesting Strings ===");
    for string in &found_strings {
        // Filter for potentially interesting strings
        let lower = string.to_lowercase();
        if lower.contains("pass")
            || lower.contains("key")
            || lower.contains("secret")
            || lower.contains("admin")
            || lower.contains("root")
            || lower.contains("auth")
            || lower.contains("token")
            || lower.contains("flag")
            || string.starts_with('/')
            || string.contains("http")
        {
            info!("  {}", string);
        }
    }

    info!("\nTotal strings found: {}", found_strings.len());
    Ok(())
}
