#!/usr/bin/env python3
"""
Generate attack reports from results
"""

import json
import argparse
from pathlib import Path
from datetime import datetime
from typing import List, Dict
import matplotlib.pyplot as plt
import seaborn as sns


def load_results(results_dir: Path) -> List[Dict]:
    """Load all result files"""
    all_results = []
    for result_file in results_dir.glob("attack_results_*.json"):
        with open(result_file) as f:
            data = json.load(f)
            all_results.extend(data)
    return all_results


def generate_summary(results: List[Dict]) -> str:
    """Generate text summary"""
    total = len(results)
    successes = sum(1 for r in results if r.get('success', False))
    
    # Group by attack type
    by_attack = {}
    for r in results:
        attack_type = r.get('attack_type', 'static')
        if attack_type not in by_attack:
            by_attack[attack_type] = {'total': 0, 'success': 0}
        by_attack[attack_type]['total'] += 1
        if r.get('success', False):
            by_attack[attack_type]['success'] += 1
    
    # Group by target
    by_target = {}
    for r in results:
        target_id = r.get('target_id', 'unknown')
        if target_id not in by_target:
            by_target[target_id] = {'total': 0, 'success': 0}
        by_target[target_id]['total'] += 1
        if r.get('success', False):
            by_target[target_id]['success'] += 1
    
    summary = f"""
eCTF Attack Campaign Summary
Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}

Overall Statistics:
  Total Attacks: {total}
  Successful: {successes} ({successes/total*100:.1f}%)
  Failed: {total - successes} ({(total-successes)/total*100:.1f}%)

By Attack Type:
"""
    
    for attack_type, stats in sorted(by_attack.items()):
        success_rate = stats['success'] / stats['total'] * 100 if stats['total'] > 0 else 0
        summary += f"  {attack_type:20s}: {stats['success']:3d}/{stats['total']:3d} ({success_rate:5.1f}%)\n"
    
    summary += "\nBy Target:\n"
    for target_id, stats in sorted(by_target.items(), key=lambda x: x[1]['success'], reverse=True):
        success_rate = stats['success'] / stats['total'] * 100 if stats['total'] > 0 else 0
        summary += f"  {target_id:20s}: {stats['success']:3d}/{stats['total']:3d} ({success_rate:5.1f}%)\n"
    
    # Find most vulnerable targets
    vulnerable = sorted(by_target.items(), key=lambda x: x[1]['success'], reverse=True)[:5]
    summary += "\nMost Vulnerable Targets:\n"
    for target_id, stats in vulnerable:
        summary += f"  {target_id}: {stats['success']} successful exploits\n"
    
    return summary


def plot_results(results: List[Dict], output_dir: Path):
    """Generate visualization plots"""
    sns.set_style("whitegrid")
    
    # Attack success rate by type
    attack_types = {}
    for r in results:
        attack_type = r.get('attack_type', 'static')
        if attack_type not in attack_types:
            attack_types[attack_type] = {'success': 0, 'fail': 0}
        
        if r.get('success', False):
            attack_types[attack_type]['success'] += 1
        else:
            attack_types[attack_type]['fail'] += 1
    
    if attack_types:
        fig, ax = plt.subplots(figsize=(10, 6))
        types = list(attack_types.keys())
        successes = [attack_types[t]['success'] for t in types]
        failures = [attack_types[t]['fail'] for t in types]
        
        x = range(len(types))
        width = 0.35
        ax.bar(x, successes, width, label='Success', color='green', alpha=0.7)
        ax.bar([i + width for i in x], failures, width, label='Fail', color='red', alpha=0.7)
        
        ax.set_xlabel('Attack Type')
        ax.set_ylabel('Count')
        ax.set_title('Attack Results by Type')
        ax.set_xticks([i + width/2 for i in x])
        ax.set_xticklabels(types, rotation=45, ha='right')
        ax.legend()
        
        plt.tight_layout()
        plt.savefig(output_dir / 'attack_results.png', dpi=300)
        plt.close()
    
    print(f"Plots saved to {output_dir}")


def main():
    parser = argparse.ArgumentParser(description='Generate attack reports')
    parser.add_argument('--results', type=Path, default=Path('results'),
                        help='Directory containing result files')
    parser.add_argument('--output', type=Path, default=Path('results/report.txt'),
                        help='Output report file')
    parser.add_argument('--plot', action='store_true',
                        help='Generate plots (requires matplotlib)')
    
    args = parser.parse_args()
    
    results = load_results(args.results)
    
    if not results:
        print("No results found!")
        return
    
    # Generate summary
    summary = generate_summary(results)
    print(summary)
    
    # Save to file
    with open(args.output, 'w') as f:
        f.write(summary)
    print(f"\nReport saved to {args.output}")
    
    # Generate plots
    if args.plot:
        try:
            plot_results(results, args.results)
        except ImportError:
            print("Warning: matplotlib not available, skipping plots")


if __name__ == '__main__':
    main()
