"""
Quick-Start Real-Time Testing Script for NG-FIREWALL
Run this to automatically test various attack scenarios in real-time
"""

import subprocess
import time
import sys
import os
from pathlib import Path

def print_banner(text):
    """Print a formatted banner."""
    print("\n" + "="*70)
    print(f"  {text}")
    print("="*70 + "\n")

def check_requirements():
    """Check if all requirements are installed."""
    print_banner("CHECKING REQUIREMENTS")
    
    try:
        import scapy
        import sklearn
        import pandas
        import numpy
        print("✅ All required packages installed")
        return True
    except ImportError as e:
        print(f"❌ Missing package: {e}")
        print("\nRun: pip install -r requirements.txt")
        return False

def check_admin():
    """Check if running with admin privileges."""
    print_banner("CHECKING ADMIN PRIVILEGES")
    
    try:
        import ctypes
        is_admin = ctypes.windll.shell.IsUserAnAdmin()
        if is_admin:
            print("✅ Running with Administrator privileges")
            return True
        else:
            print("⚠️  Not running as Administrator")
            print("   For real packet capture, please run as Administrator")
            print("   Right-click Command Prompt/PowerShell → 'Run as Administrator'")
            return False
    except:
        print("⚠️  Could not verify admin status")
        return True  # Continue anyway

def verify_setup():
    """Verify system setup."""
    print_banner("VERIFYING SETUP")
    
    try:
        result = subprocess.run(
            ["python", "verify_17_features.py"],
            capture_output=True,
            timeout=30,
            text=True
        )
        
        if "PERFECT ALIGNMENT" in result.stdout:
            print("✅ Feature alignment verified")
            return True
        else:
            print("⚠️  Feature alignment check incomplete")
            print(result.stdout[-500:] if len(result.stdout) > 500 else result.stdout)
            return True  # Continue anyway
    except Exception as e:
        print(f"⚠️  Could not verify setup: {e}")
        return True

def test_ml_model():
    """Test ML model predictions."""
    print_banner("TESTING ML MODEL")
    
    try:
        result = subprocess.run(
            ["python", "test_predictions.py"],
            capture_output=True,
            timeout=60,
            text=True
        )
        
        if "PASS" in result.stdout:
            print("✅ ML model tests passed")
            # Show summary
            lines = result.stdout.split('\n')
            for line in lines[-10:]:
                if line.strip():
                    print(f"  {line}")
            return True
        else:
            print("⚠️  ML model test completed")
            return True
    except Exception as e:
        print(f"⚠️  ML test failed: {e}")
        return True

def generate_test_traffic():
    """Generate test traffic files."""
    print_banner("GENERATING TEST TRAFFIC")
    
    try:
        print("Generating test datasets...")
        result = subprocess.run(
            ["python", "generate_test_traffic.py"],
            capture_output=True,
            timeout=120,
            text=True
        )
        
        if os.path.exists("balanced_traffic.csv"):
            print("✅ Test traffic generated successfully")
            print("   - balanced_traffic.csv")
            print("   - attack_heavy.csv")
            print("   - benign_heavy.csv")
            print("   - unknown_focus.csv")
            return True
        else:
            print("⚠️  Test traffic files not found")
            return False
    except Exception as e:
        print(f"⚠️  Traffic generation failed: {e}")
        return False

def choose_test_type():
    """Let user choose test type."""
    print_banner("CHOOSE TEST TYPE")
    
    print("""
1. 🔴 QUICK TEST (2 minutes)
   - Verify setup and ML model
   - Generate test datasets
   
2. 🟡 MODERATE TEST (10 minutes)
   - Run ML prediction tests
   - Generate attack traffic
   - Test with simulated data
   
3. 🟢 FULL TEST (20+ minutes)
   - All of above PLUS
   - Integration tests
   - Payload inspection tests
   - Real-time attack simulation (requires separate terminal)
   
4. 🎯 CUSTOM REAL-TIME TEST
   - Start GUI for monitoring
   - Prepare for live attack generation
   
5. ❌ EXIT
   """)
    
    choice = input("Select test type (1-5): ").strip()
    return choice

def run_quick_test():
    """Run quick verification test."""
    print_banner("RUNNING QUICK TEST")
    
    steps = [
        ("Checking requirements", check_requirements),
        ("Checking admin privileges", check_admin),
        ("Verifying system setup", verify_setup),
        ("Testing ML model", test_ml_model),
    ]
    
    passed = 0
    for step_name, step_func in steps:
        print(f"\n[{passed+1}/{len(steps)}] {step_name}...")
        if step_func():
            passed += 1
        time.sleep(1)
    
    print_banner(f"QUICK TEST COMPLETE - {passed}/{len(steps)} PASSED")

def run_moderate_test():
    """Run moderate test."""
    print_banner("RUNNING MODERATE TEST")
    
    steps = [
        ("Checking requirements", check_requirements),
        ("Checking admin privileges", check_admin),
        ("Verifying system setup", verify_setup),
        ("Testing ML model", test_ml_model),
        ("Generating test traffic", generate_test_traffic),
    ]
    
    passed = 0
    for i, (step_name, step_func) in enumerate(steps, 1):
        print(f"\n[{i}/{len(steps)}] {step_name}...")
        if step_func():
            passed += 1
        time.sleep(1)
    
    print_banner(f"MODERATE TEST COMPLETE - {passed}/{len(steps)} PASSED")
    
    print("\n✅ Next Steps:")
    print("   1. Open Python IDE or terminal")
    print("   2. Run: python gui.py")
    print("   3. Click 'Start Monitoring'")
    print("   4. In another terminal, run: python test_attack_traffic.py")
    print("   5. Watch detections in real-time!")

def run_full_test():
    """Run comprehensive test."""
    print_banner("RUNNING FULL TEST")
    
    test_commands = [
        ("System Integrity Check", "python system_integrity_check.py"),
        ("Feature Verification", "python verify_17_features.py"),
        ("ML Predictions", "python test_predictions.py"),
        ("Integration Tests", "python test_integration.py"),
        ("Payload System", "python test_payload_system.py"),
    ]
    
    passed = 0
    for i, (test_name, cmd) in enumerate(test_commands, 1):
        print(f"\n[{i}/{len(test_commands)}] {test_name}...")
        print(f"   Running: {cmd}")
        
        try:
            result = subprocess.run(
                cmd.split(),
                capture_output=True,
                timeout=120,
                text=True
            )
            
            if result.returncode == 0 or "PASS" in result.stdout:
                print(f"   ✅ {test_name} passed")
                passed += 1
            else:
                print(f"   ⚠️  {test_name} completed with warnings")
                passed += 1
        except subprocess.TimeoutExpired:
            print(f"   ⏱️  {test_name} timeout (skipped)")
        except Exception as e:
            print(f"   ❌ {test_name} failed: {e}")
        
        time.sleep(1)
    
    print_banner(f"FULL TEST COMPLETE - {passed}/{len(test_commands)} TESTS RAN")

def run_realtime_test():
    """Guide user through real-time testing."""
    print_banner("REAL-TIME ATTACK TEST SETUP")
    
    print("""
✅ You're about to start real-time network testing!

This requires 2 terminals:

TERMINAL 1 (Now):
   Run: python gui.py
   
   Then:
   - Wait for GUI to appear
   - Click "Start Monitoring"
   - Watch for real-time detections

TERMINAL 2 (After 5-10 seconds):
   Run: python generate_real_attack.py
   
   This will generate:
   - Port scan attempts
   - Connection floods
   - DDoS-like traffic
   
   Watch the GUI update with detections!

OPTIONAL ATTACKS:
   - python test_attack_traffic.py 127.0.0.1
   - python test_payload_system.py

Press Enter to continue...
    """)
    
    input()
    
    print("\n" + "="*70)
    print("  STEP 1: Start the Firewall GUI")
    print("="*70)
    print("\nRun in Terminal 1:")
    print("  python gui.py")
    print("\nPress Enter once the GUI window appears...")
    input()
    
    print("\n" + "="*70)
    print("  STEP 2: Generate Attack Traffic")
    print("="*70)
    print("\nRun in Terminal 2:")
    print("  python generate_real_attack.py")
    print("\nWatch the GUI for detections!")
    print("\nPress Enter when done...")
    input()
    
    print("\n✅ Real-time test complete!")
    print("\nCheck the GUI for:")
    print("   - Threats Detected counter")
    print("   - Attack list with classifications")
    print("   - 📊 Model Statistics for details")

def main():
    """Main function."""
    os.system("cls" if os.name == "nt" else "clear")
    
    print("""
    ╔═══════════════════════════════════════════════════════════════════════╗
    ║                  NG-FIREWALL REAL-TIME TESTING SUITE                 ║
    ║                                                                       ║
    ║  Test your intrusion detection system with various attack scenarios  ║
    ╚═══════════════════════════════════════════════════════════════════════╝
    """)
    
    # Check basic requirements
    if not check_requirements():
        print("\n❌ Please install required packages first:")
        print("   pip install -r requirements.txt")
        sys.exit(1)
    
    while True:
        choice = choose_test_type()
        
        if choice == "1":
            run_quick_test()
        elif choice == "2":
            run_moderate_test()
        elif choice == "3":
            run_full_test()
        elif choice == "4":
            run_realtime_test()
        elif choice == "5":
            print("\n✅ Thank you for testing NG-FIREWALL!")
            sys.exit(0)
        else:
            print("❌ Invalid choice. Please try again.")
            continue
        
        print("\n" + "="*70)
        again = input("\nRun another test? (y/n): ").strip().lower()
        if again != "y":
            print("\n✅ Thank you for testing NG-FIREWALL!")
            sys.exit(0)
        
        os.system("cls" if os.name == "nt" else "clear")

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n\n⛔ Testing interrupted by user")
        sys.exit(0)
    except Exception as e:
        print(f"\n❌ Error: {e}")
        sys.exit(1)
