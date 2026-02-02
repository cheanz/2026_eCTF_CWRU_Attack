use anyhow::Result;
use protocols::{Packet, PacketType};
use serialport::SerialPort;
use std::fs::File;
use std::io::Write;
use std::time::{Duration, Instant};
use tracing::{info, debug};

#[derive(Debug)]
struct TimingSample {
    iteration: usize,
    payload: Vec<u8>,
    elapsed_micros: u128,
}

pub async fn analyze(port: &str, samples: usize, output_file: &str) -> Result<()> {
    info!("Starting timing analysis on {} ({} samples)", port, samples);

    let mut serial = serialport::new(port, 115200)
        .timeout(Duration::from_secs(2))
        .open()?;

    let mut timing_samples = Vec::new();

    // Test different payloads
    let test_payloads = vec![
        b"A".to_vec(),
        b"AAAA".to_vec(),
        b"AAAAAAAAAAAAAAAA".to_vec(),
        vec![0x00; 64],
        vec![0xFF; 64],
        b"admin".to_vec(),
        b"root".to_vec(),
        b"password".to_vec(),
    ];

    for i in 0..samples {
        let payload = &test_payloads[i % test_payloads.len()];
        
        // Measure round-trip time
        let packet = Packet::new(PacketType::Command, payload);
        let bytes = packet.to_bytes();

        let start = Instant::now();
        serial.write_all(&bytes)?;
        
        let mut response = vec![0u8; 1024];
        let _ = serial.read(&mut response);
        
        let elapsed = start.elapsed();

        timing_samples.push(TimingSample {
            iteration: i,
            payload: payload.clone(),
            elapsed_micros: elapsed.as_micros(),
        });

        if i % 100 == 0 {
            info!("Collected {}/{} samples", i, samples);
        }

        debug!("Sample {}: {} μs", i, elapsed.as_micros());
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // Save results
    save_timing_data(&timing_samples, output_file)?;
    
    // Analyze for anomalies
    analyze_timing_anomalies(&timing_samples);

    info!("Timing analysis complete. Data saved to: {}", output_file);
    Ok(())
}

fn save_timing_data(samples: &[TimingSample], output_file: &str) -> Result<()> {
    let mut file = File::create(output_file)?;
    
    writeln!(file, "iteration,payload_hex,elapsed_micros")?;
    for sample in samples {
        writeln!(
            file,
            "{},{},{}",
            sample.iteration,
            hex::encode(&sample.payload),
            sample.elapsed_micros
        )?;
    }
    
    Ok(())
}

fn analyze_timing_anomalies(samples: &[TimingSample]) {
    if samples.is_empty() {
        return;
    }

    let timings: Vec<u128> = samples.iter().map(|s| s.elapsed_micros).collect();
    let mean = timings.iter().sum::<u128>() / timings.len() as u128;
    
    let variance: f64 = timings.iter()
        .map(|&t| {
            let diff = t as f64 - mean as f64;
            diff * diff
        })
        .sum::<f64>() / timings.len() as f64;
    
    let std_dev = variance.sqrt();

    info!("Timing statistics:");
    info!("  Mean: {} μs", mean);
    info!("  Std Dev: {:.2} μs", std_dev);
    info!("  Min: {} μs", timings.iter().min().unwrap());
    info!("  Max: {} μs", timings.iter().max().unwrap());

    // Find outliers (> 2 std deviations)
    let threshold = mean as f64 + (2.0 * std_dev);
    let outliers: Vec<_> = samples.iter()
        .filter(|s| s.elapsed_micros as f64 > threshold)
        .collect();

    if !outliers.is_empty() {
        info!("Found {} timing outliers:", outliers.len());
        for outlier in outliers.iter().take(5) {
            info!("  Iteration {}: {} μs (payload: {})",
                outlier.iteration,
                outlier.elapsed_micros,
                hex::encode(&outlier.payload)
            );
        }
    }
}
