#!/usr/bin/env python3
"""
Quick plotting utilities for timing analysis results
"""

import pandas as pd
import matplotlib.pyplot as plt
import seaborn as sns
import argparse
from pathlib import Path

sns.set_style("whitegrid")


def plot_timing_analysis(csv_file: Path, output_file: Path = None):
    """Plot timing analysis results"""
    df = pd.read_csv(csv_file)
    
    fig, (ax1, ax2) = plt.subplots(2, 1, figsize=(12, 8))
    
    # Time series plot
    ax1.plot(df['iteration'], df['elapsed_micros'], linewidth=0.5, alpha=0.7)
    ax1.set_xlabel('Iteration')
    ax1.set_ylabel('Elapsed Time (μs)')
    ax1.set_title('Timing Measurements Over Iterations')
    
    # Distribution plot
    ax2.hist(df['elapsed_micros'], bins=50, edgecolor='black', alpha=0.7)
    ax2.set_xlabel('Elapsed Time (μs)')
    ax2.set_ylabel('Frequency')
    ax2.set_title('Timing Distribution')
    
    # Mark outliers
    mean = df['elapsed_micros'].mean()
    std = df['elapsed_micros'].std()
    outlier_threshold = mean + 2 * std
    ax2.axvline(outlier_threshold, color='red', linestyle='--', label=f'2σ threshold')
    ax2.legend()
    
    plt.tight_layout()
    
    if output_file:
        plt.savefig(output_file, dpi=300)
        print(f"Plot saved to {output_file}")
    else:
        plt.show()


def plot_crash_timeline(crashes_dir: Path, output_file: Path = None):
    """Plot crash discovery timeline"""
    crash_files = list(crashes_dir.glob("*.bin"))
    
    if not crash_files:
        print("No crash files found")
        return
    
    # Extract timestamps from filenames
    data = []
    for f in crash_files:
        parts = f.stem.split('_')
        if len(parts) >= 3:
            timestamp = int(parts[1])
            iteration = int(parts[2].replace('iter', ''))
            data.append({'timestamp': timestamp, 'iteration': iteration})
    
    df = pd.DataFrame(data).sort_values('iteration')
    
    plt.figure(figsize=(12, 6))
    plt.scatter(df['iteration'], range(len(df)), s=50, alpha=0.6)
    plt.xlabel('Iteration')
    plt.ylabel('Crash Number')
    plt.title(f'Crash Discovery Timeline ({len(df)} crashes)')
    plt.grid(True, alpha=0.3)
    
    if output_file:
        plt.savefig(output_file, dpi=300)
        print(f"Plot saved to {output_file}")
    else:
        plt.show()


def main():
    parser = argparse.ArgumentParser(description='Plot analysis results')
    parser.add_argument('--timing', type=Path, help='CSV file with timing data')
    parser.add_argument('--crashes', type=Path, help='Directory with crash files')
    parser.add_argument('--output', type=Path, help='Output file for plot')
    
    args = parser.parse_args()
    
    if args.timing:
        plot_timing_analysis(args.timing, args.output)
    elif args.crashes:
        plot_crash_timeline(args.crashes, args.output)
    else:
        print("Please specify --timing or --crashes")


if __name__ == '__main__':
    main()
