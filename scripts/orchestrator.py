#!/usr/bin/env python3
"""
eCTF Attack Orchestrator
Batch-run attacks across multiple targets
"""

import yaml
import subprocess
import json
import argparse
from pathlib import Path
from datetime import datetime
from typing import List, Dict
import concurrent.futures
import logging

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)


class Target:
    def __init__(self, data: Dict):
        self.id = data['id']
        self.serial_port = data.get('serial_port')
        self.ip = data.get('ip')
        self.firmware = data.get('firmware')


class AttackOrchestrator:
    def __init__(self, config_path: Path, results_dir: Path):
        self.config_path = config_path
        self.results_dir = results_dir
        self.results_dir.mkdir(parents=True, exist_ok=True)
        
        with open(config_path) as f:
            config = yaml.safe_load(f)
            self.targets = [Target(t) for t in config['targets']]
    
    def run_attack(self, target: Target, attack_type: str) -> Dict:
        """Run a single attack against a target"""
        logger.info(f"Running {attack_type} attack on {target.id}")
        
        result = {
            'target_id': target.id,
            'attack_type': attack_type,
            'timestamp': datetime.now().isoformat(),
            'success': False,
            'output': '',
            'error': ''
        }
        
        try:
            if attack_type == 'ping':
                cmd = ['cargo', 'run', '--release', '-p', 'exploit-client', '--',
                       'ping', '--port', target.serial_port]
            elif attack_type == 'overflow':
                cmd = ['cargo', 'run', '--release', '-p', 'exploit-client', '--',
                       'overflow', '--port', target.serial_port]
            elif attack_type == 'format-string':
                cmd = ['cargo', 'run', '--release', '-p', 'exploit-client', '--',
                       'format-string', '--port', target.serial_port]
            elif attack_type == 'fuzz':
                cmd = ['cargo', 'run', '--release', '-p', 'fuzzer', '--',
                       '--config', str(self.config_path), '--target', target.id,
                       '--iterations', '500']
            else:
                raise ValueError(f"Unknown attack type: {attack_type}")
            
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=300  # 5 minute timeout
            )
            
            result['output'] = proc.stdout
            result['error'] = proc.stderr
            result['success'] = proc.returncode == 0
            
            logger.info(f"Attack {attack_type} on {target.id}: {'SUCCESS' if result['success'] else 'FAILED'}")
            
        except subprocess.TimeoutExpired:
            result['error'] = 'Attack timed out'
            logger.error(f"Attack {attack_type} on {target.id} timed out")
        except Exception as e:
            result['error'] = str(e)
            logger.error(f"Attack {attack_type} on {target.id} failed: {e}")
        
        return result
    
    def run_static_analysis(self, target: Target) -> Dict:
        """Run static analysis on target firmware"""
        if not target.firmware or not Path(target.firmware).exists():
            return {
                'target_id': target.id,
                'analysis': 'static',
                'error': 'Firmware file not found'
            }
        
        logger.info(f"Running static analysis on {target.id}")
        
        try:
            # Run vulnerability scan
            scan_output = self.results_dir / f"{target.id}_scan.json"
            cmd = ['cargo', 'run', '--release', '-p', 'binary-analysis', '--',
                   'scan', '--file', target.firmware, '--output', str(scan_output)]
            
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
            
            # Load results
            if scan_output.exists():
                with open(scan_output) as f:
                    return json.load(f)
            
            return {
                'target_id': target.id,
                'analysis': 'static',
                'output': proc.stdout,
                'error': proc.stderr
            }
            
        except Exception as e:
            logger.error(f"Static analysis failed for {target.id}: {e}")
            return {
                'target_id': target.id,
                'analysis': 'static',
                'error': str(e)
            }
    
    def run_all_attacks(self, parallel: bool = False, attack_types: List[str] = None):
        """Run all attacks across all targets"""
        if attack_types is None:
            attack_types = ['ping', 'overflow', 'format-string']
        
        logger.info(f"Starting attack campaign on {len(self.targets)} targets")
        logger.info(f"Attack types: {', '.join(attack_types)}")
        
        all_results = []
        
        # Run static analysis first
        logger.info("Phase 1: Static Analysis")
        for target in self.targets:
            result = self.run_static_analysis(target)
            all_results.append(result)
        
        # Run dynamic attacks
        logger.info("Phase 2: Dynamic Attacks")
        
        if parallel:
            with concurrent.futures.ThreadPoolExecutor(max_workers=4) as executor:
                futures = []
                for target in self.targets:
                    if not target.serial_port:
                        continue
                    for attack_type in attack_types:
                        future = executor.submit(self.run_attack, target, attack_type)
                        futures.append(future)
                
                for future in concurrent.futures.as_completed(futures):
                    result = future.result()
                    all_results.append(result)
        else:
            for target in self.targets:
                if not target.serial_port:
                    logger.warning(f"Skipping {target.id}: no serial port configured")
                    continue
                
                for attack_type in attack_types:
                    result = self.run_attack(target, attack_type)
                    all_results.append(result)
        
        # Save results
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        results_file = self.results_dir / f"attack_results_{timestamp}.json"
        
        with open(results_file, 'w') as f:
            json.dump(all_results, f, indent=2)
        
        logger.info(f"Attack campaign complete. Results saved to {results_file}")
        
        # Print summary
        successes = sum(1 for r in all_results if r.get('success', False))
        logger.info(f"Summary: {successes}/{len(all_results)} attacks succeeded")
        
        return all_results


def main():
    parser = argparse.ArgumentParser(description='eCTF Attack Orchestrator')
    parser.add_argument('--config', type=Path, default=Path('configs/targets.yaml'),
                        help='Path to targets configuration file')
    parser.add_argument('--results', type=Path, default=Path('results'),
                        help='Directory for results output')
    parser.add_argument('--parallel', action='store_true',
                        help='Run attacks in parallel (faster but may interfere)')
    parser.add_argument('--attacks', nargs='+', 
                        choices=['ping', 'overflow', 'format-string', 'fuzz'],
                        help='Specific attacks to run (default: all)')
    
    args = parser.parse_args()
    
    orchestrator = AttackOrchestrator(args.config, args.results)
    orchestrator.run_all_attacks(parallel=args.parallel, attack_types=args.attacks)


if __name__ == '__main__':
    main()
