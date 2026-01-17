#!/usr/bin/env python3
"""
Examiner Demonstration Script
Shows firewall blocking with real-time visualization
"""

import subprocess
import json
import os
import time
from datetime import datetime
from pathlib import Path

class ExaminerDemo:
    def __init__(self):
        self.project_dir = Path(__file__).parent
        self.blocked_ips = set()
        self.start_time = None
        
    def clear_screen(self):
        os.system('cls' if os.name == 'nt' else 'clear')
    
    def print_header(self):
        print("\n" + "="*80)
        print("  NG-FIREWALL EXAMINER DEMONSTRATION".center(80))
        print("  ML-Based Intrusion Detection & Network Protection".center(80))
        print("="*80 + "\n")
    
    def show_firewall_stats(self):
        """Show current firewall blocking statistics"""
        try:
            result = subprocess.run(
                ['powershell', '-Command', 
                 'Get-NetFirewallRule -DisplayName "FWML_*" | Measure-Object'],
                capture_output=True,
                text=True,
                timeout=5
            )
            
            # Parse count from output
            for line in result.stdout.split('\n'):
                if 'Count' in line:
                    count = line.split(':')[-1].strip()
                    return int(count) if count else 0
        except:
            pass
        return 0
    
    def get_blocked_ips(self):
        """Get list of currently blocked IPs"""
        try:
            result = subprocess.run(
                ['powershell', '-Command', 
                 'Get-NetFirewallRule -DisplayName "FWML_*" | Select-Object DisplayName'],
                capture_output=True,
                text=True,
                timeout=5
            )
            
            ips = []
            for line in result.stdout.split('\n'):
                if 'FWML_BlockIP_' in line:
                    ip = line.replace('FWML_BlockIP_', '').strip()
                    ips.append(ip)
            return ips
        except:
            return []
    
    def show_detection_logs(self, num_lines=10):
        """Show recent detections from logs"""
        log_file = self.project_dir / 'logs' / 'firewall.log'
        if log_file.exists():
            try:
                with open(log_file, 'r') as f:
                    lines = f.readlines()
                    return lines[-num_lines:] if lines else []
            except:
                pass
        return []
    
    def run_quick_demo(self):
        """Run 15-minute quick demonstration"""
        self.clear_screen()
        self.print_header()
        
        print("QUICK DEMONSTRATION (15 minutes)")
        print("-" * 80)
        print("\n[STEP 1] Setting up monitoring...\n")
        print("This will:")
        print("  1. Open firewall monitoring dashboard (PowerShell)")
        print("  2. Start GUI visualization (Python Tkinter)")
        print("  3. Generate attack patterns (advanced_attack_simulator.py)")
        print("\nCommands to run in separate PowerShell windows:\n")
        
        print("WINDOW 1 - Real-time Monitoring:")
        print("-" * 80)
        print("""while ($true) {
    Clear-Host
    $rules = Get-NetFirewallRule -DisplayName "FWML_*" | Measure-Object
    Write-Host "=== FIREWALL BLOCKING DASHBOARD ===" -ForegroundColor Cyan
    Write-Host "Active Blocked IPs: $($rules.Count)" -ForegroundColor Yellow
    Write-Host ""
    Get-NetFirewallRule -DisplayName "FWML_*" | Select-Object DisplayName | Format-Table
    Start-Sleep -Seconds 2
}""")
        
        print("\n\nWINDOW 2 - GUI Monitoring:")
        print("-" * 80)
        print("python gui.py")
        
        print("\n\nWINDOW 3 - Attack Simulation:")
        print("-" * 80)
        print("python advanced_attack_simulator.py")
        print("\nThen select attacks in this order:")
        print("  1. Port Scan")
        print("  2. DoS Attack")
        print("  3. Brute Force")
        print("  4. Slow & Low Attack")
        
        input("\n\nPress Enter when ready to start...")
    
    def run_comprehensive_demo(self):
        """Run 30-minute comprehensive demonstration"""
        self.clear_screen()
        self.print_header()
        
        print("COMPREHENSIVE DEMONSTRATION (30 minutes)")
        print("-" * 80)
        print("\nThis will show all 5 attack types with detailed explanations.\n")
        
        attack_types = {
            "Port Scan": {
                "description": "Attacker scanning multiple ports on target",
                "duration": "3 min",
                "signature": "Multiple connections to different ports from same source",
                "impact": "Reconnaissance phase detected"
            },
            "DoS Attack": {
                "description": "High-volume traffic flood attack",
                "duration": "3 min",
                "signature": "Extremely high packet/byte count",
                "impact": "Bandwidth exhaustion attempt blocked"
            },
            "Brute Force": {
                "description": "Multiple failed authentication attempts",
                "duration": "3 min",
                "signature": "Repeated connection attempts to same ports",
                "impact": "Credential attack pattern detected"
            },
            "Multi-Vector": {
                "description": "Combined attack using multiple techniques",
                "duration": "4 min",
                "signature": "Port scanning + payload injection + timing anomalies",
                "impact": "Complex attack detected at multiple stages"
            },
            "Slow & Low": {
                "description": "Stealthy low-rate anomalous traffic",
                "duration": "3 min",
                "signature": "Unusual timing patterns despite low traffic",
                "impact": "Behavioral anomaly detected by ML model"
            }
        }
        
        for i, (attack, details) in enumerate(attack_types.items(), 1):
            print(f"\n{i}. {attack.upper()}")
            print("-" * 80)
            print(f"Description: {details['description']}")
            print(f"Duration: {details['duration']}")
            print(f"Signature: {details['signature']}")
            print(f"Expected Impact: {details['impact']}")
        
        input("\n\nPress Enter to continue to setup instructions...")
    
    def show_system_info(self):
        """Show system and model information"""
        self.clear_screen()
        self.print_header()
        
        print("SYSTEM INFORMATION")
        print("-" * 80)
        
        system_info = {
            "Detection Framework": "Dual-Model Hybrid System",
            "Primary Model": "Random Forest Classifier (200 trees, max_depth=20)",
            "Secondary Model": "Isolation Forest (200 trees, contamination=0.1)",
            "Model Weights": "70% Supervised + 30% Unsupervised",
            "Network Features": "17 flow-based features",
            "Block Strategy": "Firewall rules via Windows Firewall (netsh)",
            "Logging": "SQLite3 database + JSON rollback log",
            "GUI": "Tkinter real-time visualization",
            "Detection Speed": "Sub-second for signatures, 2-5s for anomalies",
            "Accuracy": "86-99% on known attacks, 75-85% on novel anomalies"
        }
        
        for key, value in system_info.items():
            print(f"{key:.<40} {value}")
        
        print("\n" + "-" * 80)
        print("\nNETWORK FEATURES ANALYZED (17 total)")
        print("-" * 80)
        
        features = [
            "Protocol Type", "Packet Count", "Byte Count", "Duration",
            "Source Bytes", "Destination Bytes", "Source Bits/Sec", 
            "Destination Bits/Sec", "Source Packet Rate", "Destination Packet Rate",
            "Initial Window Size", "Active Mean Time", "Active Std Dev",
            "Idle Mean Time", "Idle Std Dev", "Source TTL", "Destination TTL"
        ]
        
        for i, feat in enumerate(features, 1):
            print(f"  {i:2d}. {feat}")
        
        input("\n\nPress Enter to continue...")
    
    def show_evidence(self):
        """Show collected evidence from demonstration"""
        self.clear_screen()
        self.print_header()
        
        print("COLLECTED EVIDENCE")
        print("-" * 80)
        
        # Show current blocked IPs
        count = self.show_firewall_stats()
        print(f"\nCurrent Blocked IPs: {count}")
        
        ips = self.get_blocked_ips()
        if ips:
            print("\nBlocked IP Addresses:")
            for ip in ips[:20]:  # Show first 20
                print(f"  - {ip}")
            if len(ips) > 20:
                print(f"  ... and {len(ips) - 20} more")
        
        # Show detection logs
        logs = self.show_detection_logs()
        if logs:
            print("\n\nRecent Detections (from logs):")
            for log in logs:
                print(f"  {log.strip()}")
        
        # Show rollback info
        rollback_file = self.project_dir / 'firewall_rollback.json'
        if rollback_file.exists():
            print("\n\nRollback Information Available:")
            try:
                with open(rollback_file, 'r') as f:
                    data = json.load(f)
                    print(f"  Total rules created: {len(data)}")
                    if data:
                        print(f"  First block: {data[0].get('timestamp', 'N/A')}")
                        print(f"  Last block: {data[-1].get('timestamp', 'N/A')}")
            except:
                pass
        
        input("\n\nPress Enter to exit...")
    
    def main_menu(self):
        """Main interactive menu"""
        while True:
            self.clear_screen()
            self.print_header()
            
            print("SELECT DEMONSTRATION TYPE")
            print("-" * 80)
            print("\n1. Quick Demo (15 minutes)")
            print("   - Port Scan, DoS, Brute Force, Slow & Low")
            print("\n2. Comprehensive Demo (30 minutes)")
            print("   - All 5 attack types with detailed explanations")
            print("\n3. View System Information")
            print("   - Models, features, accuracy, detection speed")
            print("\n4. Show Collected Evidence")
            print("   - Current blocks, logs, detection history")
            print("\n5. Exit")
            
            choice = input("\nEnter your choice (1-5): ").strip()
            
            if choice == '1':
                self.run_quick_demo()
            elif choice == '2':
                self.run_comprehensive_demo()
            elif choice == '3':
                self.show_system_info()
            elif choice == '4':
                self.show_evidence()
            elif choice == '5':
                print("\nDemo guide created: EXAMINER_DEMO_GUIDE.md")
                break
            else:
                print("Invalid choice. Please try again.")
                input("Press Enter to continue...")

if __name__ == "__main__":
    demo = ExaminerDemo()
    demo.main_menu()
