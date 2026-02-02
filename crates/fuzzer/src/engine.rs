use anyhow::Result;
use protocols::{Packet, PacketType, MAX_PAYLOAD_SIZE};
use rand::Rng;
use serialport::SerialPort;
use std::fs;
use std::path::Path;
use std::time::{Duration, SystemTime};
use tracing::{debug, info, warn};

/// Fuzzing strategies
#[derive(Debug, Clone, Copy)]
enum FuzzStrategy {
    Random,
    Sequential,
    EdgeCases,
    ValidMutation,
}

pub async fn fuzz_target(
    target_id: &str,
    port: &str,
    iterations: usize,
    output_dir: &Path,
) -> Result<usize> {
    let mut crash_count = 0;
    let mut rng = rand::thread_rng();

    for i in 0..iterations {
        let strategy = match i % 4 {
            0 => FuzzStrategy::Random,
            1 => FuzzStrategy::Sequential,
            2 => FuzzStrategy::EdgeCases,
            _ => FuzzStrategy::ValidMutation,
        };

        debug!("Iteration {}/{} - Strategy: {:?}", i + 1, iterations, strategy);

        // Generate fuzz payload
        let payload = generate_payload(strategy, &mut rng);

        // Send to target
        match send_and_check(port, &payload).await {
            Ok(crashed) => {
                if crashed {
                    crash_count += 1;
                    save_crash_input(target_id, i, &payload, output_dir)?;
                    info!("CRASH detected on iteration {}", i + 1);
                }
            }
            Err(e) => {
                warn!("Communication error on iteration {}: {}", i + 1, e);
            }
        }

        if i % 100 == 0 {
            info!("Progress: {}/{} iterations, {} crashes", i, iterations, crash_count);
        }

        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    Ok(crash_count)
}

fn generate_payload(strategy: FuzzStrategy, rng: &mut impl Rng) -> Vec<u8> {
    match strategy {
        FuzzStrategy::Random => {
            let len = rng.gen_range(1..MAX_PAYLOAD_SIZE);
            (0..len).map(|_| rng.gen()).collect()
        }
        FuzzStrategy::Sequential => {
            let len = rng.gen_range(1..MAX_PAYLOAD_SIZE);
            (0..len).map(|i| (i % 256) as u8).collect()
        }
        FuzzStrategy::EdgeCases => {
            // Try boundary values
            let patterns = vec![
                vec![0u8; 256],           // All zeros
                vec![0xFF; 256],          // All ones
                vec![0x41; 512],          // Overflow size
                vec![0x00, 0xFF, 0x00, 0xFF], // Alternating
                b"%n%n%n%n%n".to_vec(),   // Format strings
                b"\x00\x00\x00\x00".to_vec(), // NULL bytes
            ];
            patterns[rng.gen_range(0..patterns.len())].clone()
        }
        FuzzStrategy::ValidMutation => {
            // Start with valid packet and mutate
            let mut payload = b"VALID_COMMAND".to_vec();
            let mutation_count = rng.gen_range(1..5);
            for _ in 0..mutation_count {
                if !payload.is_empty() {
                    let pos = rng.gen_range(0..payload.len());
                    payload[pos] = rng.gen();
                }
            }
            payload
        }
    }
}

async fn send_and_check(port: &str, payload: &[u8]) -> Result<bool> {
    let mut serial = serialport::new(port, 115200)
        .timeout(Duration::from_millis(500))
        .open()?;

    // Create packet with fuzz payload
    let packet = Packet::new(PacketType::Data, payload);
    serial.write_all(&packet.to_bytes())?;

    // Check for response
    let mut response = vec![0u8; 1024];
    match serial.read(&mut response) {
        Ok(n) => {
            // Check for crash indicators
            let response_str = String::from_utf8_lossy(&response[..n]);
            let crashed = response_str.contains("panic")
                || response_str.contains("fault")
                || response_str.contains("crash")
                || response_str.contains("exception")
                || n == 0;
            Ok(crashed)
        }
        Err(ref e) if e.kind() == std::io::ErrorKind::TimedOut => {
            // Timeout might indicate crash
            Ok(true)
        }
        Err(e) => Err(e.into()),
    }
}

fn save_crash_input(
    target_id: &str,
    iteration: usize,
    payload: &[u8],
    output_dir: &Path,
) -> Result<()> {
    let timestamp = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)?
        .as_secs();
    
    let filename = format!("{}_{}_iter{}.bin", target_id, timestamp, iteration);
    let filepath = output_dir.join(filename);
    
    fs::write(&filepath, payload)?;
    info!("Saved crash input to: {:?}", filepath);
    
    Ok(())
}
