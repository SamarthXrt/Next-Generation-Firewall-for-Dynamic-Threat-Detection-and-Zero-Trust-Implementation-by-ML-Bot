"""
Integration Tests for NG-FIREWALL
Tests database, logging, validation, and blocking functionality
"""

import os
import sys
import sqlite3
from pathlib import Path

# Add project to path
sys.path.insert(0, str(Path(__file__).parent))

import config
from validators import validate_ip, is_safe_to_block, validate_firewall_rule
from attack_logger import AttackLogger
from logger import detection_logger, firewall_logger

def test_database_location():
    """Test that database is in correct location."""
    print("\n" + "="*80)
    print("🧪 TEST 1: Database Location")
    print("="*80)
    
    expected_path = Path(config.DATA_DIR) / "firewall_attack_log.db"
    actual_path = Path(config.DATABASE_FILE)
    
    print(f"Expected: {expected_path}")
    print(f"Actual:   {actual_path}")
    
    if expected_path == actual_path:
        print("✅ PASS: Database path is correct")
        return True
    else:
        print("❌ FAIL: Database path mismatch")
        return False

def test_database_write():
    """Test that AttackLogger writes to correct database."""
    print("\n" + "="*80)
    print("🧪 TEST 2: Database Write")
    print("="*80)
    
    try:
        logger = AttackLogger()
        
        # Log a test attack
        test_attack = {
            'attack_type': 'TEST_ATTACK',
            'is_known': True,
            'src_ip': '192.168.1.100',
            'dst_ip': '192.168.1.1',
            'protocol': 6,
            'flow_duration': 1000.0,
            'tot_fwd_pkts': 10,
            'tot_bwd_pkts': 5,
            'totlen_fwd_pkts': 5000,
            'totlen_bwd_pkts': 2500,
            'anomaly_score': -0.5,
            'prediction_confidence': 0.95,
            'action_taken': 'logged'
        }
        
        logger.log_attack(test_attack)
        
        # Verify it was written
        conn = sqlite3.connect(config.DATABASE_FILE)
        cursor = conn.cursor()
        cursor.execute("SELECT COUNT(*) FROM attacks WHERE attack_type = 'TEST_ATTACK'")
        count = cursor.fetchone()[0]
        conn.close()
        
        if count > 0:
            print(f"✅ PASS: Test attack logged successfully ({count} records)")
            
            # Clean up test data
            conn = sqlite3.connect(config.DATABASE_FILE)
            cursor = conn.cursor()
            cursor.execute("DELETE FROM attacks WHERE attack_type = 'TEST_ATTACK'")
            conn.commit()
            conn.close()
            print("   (Test data cleaned up)")
            
            return True
        else:
            print("❌ FAIL: Test attack not found in database")
            return False
            
    except Exception as e:
        print(f"❌ FAIL: Exception during test: {e}")
        return False

def test_validators():
    """Test IP validation logic."""
    print("\n" + "="*80)
    print("🧪 TEST 3: IP Validators")
    print("="*80)
    
    test_cases = [
        # (ip, should_be_safe, description)
        ("192.168.1.1", True, "Valid private IP"),
        ("8.8.8.8", False, "Google DNS - should block"),
        ("127.0.0.1", False, "Loopback - should not block"),
        ("0.0.0.0", False, "Unspecified - should not block"),
        ("224.0.0.1", False, "Multicast - should not block"),
        ("10.0.0.1", True, "Valid private IP"),
        ("256.1.1.1", False, "Invalid IP"),
    ]
    
    passed = 0
    failed = 0
    
    for ip, should_be_safe, description in test_cases:
        is_safe, msg = is_safe_to_block(ip)
        
        if (is_safe and should_be_safe) or (not is_safe and not should_be_safe):
            print(f"✅ PASS: {description:30s} | {ip}")
            passed += 1
        else:
            print(f"❌ FAIL: {description:30s} | {ip} | {msg}")
            failed += 1
    
    print(f"\n📊 Results: {passed} passed, {failed} failed")
    return failed == 0

def test_logging():
    """Test that logging framework works."""
    print("\n" + "="*80)
    print("🧪 TEST 4: Logging Framework")
    print("="*80)
    
    try:
        # Test detection logger
        detection_logger.info("Test detection log entry")
        
        # Test firewall logger
        firewall_logger.info("Test firewall log entry")
        
        # Check if log files exist
        logs_dir = Path(__file__).parent / "logs"
        
        if logs_dir.exists():
            log_files = list(logs_dir.glob("*.log"))
            print(f"✅ PASS: Logging directory exists with {len(log_files)} log files")
            for log_file in log_files:
                print(f"   - {log_file.name}")
            return True
        else:
            print("❌ FAIL: Logs directory not found")
            return False
            
    except Exception as e:
        print(f"❌ FAIL: Exception during logging test: {e}")
        return False

def test_config_paths():
    """Test that all config paths point to data directory."""
    print("\n" + "="*80)
    print("🧪 TEST 5: Config Paths")
    print("="*80)
    
    paths_to_check = {
        'MODEL_FILE': config.MODEL_FILE,
        'DATABASE_FILE': config.DATABASE_FILE,
        'TRAINING_DATA': getattr(config, 'TRAINING_DATA', None),
    }
    
    all_correct = True
    
    for name, path in paths_to_check.items():
        if path is None:
            print(f"⏭️  Skipped: {name} not defined")
            continue
            
        if 'data' in str(path).lower():
            print(f"✅ PASS: {name} points to data directory")
            print(f"   Path: {path}")
        else:
            print(f"❌ FAIL: {name} does not point to data directory")
            print(f"   Path: {path}")
            all_correct = False
    
    return all_correct

def run_all_tests():
    """Run all integration tests."""
    print("\n" + "="*80)
    print("🛡️  NG-FIREWALL INTEGRATION TESTS")
    print("="*80)
    
    tests = [
        ("Database Location", test_database_location),
        ("Database Write", test_database_write),
        ("IP Validators", test_validators),
        ("Logging Framework", test_logging),
        ("Config Paths", test_config_paths),
    ]
    
    results = []
    
    for test_name, test_func in tests:
        try:
            result = test_func()
            results.append((test_name, result))
        except Exception as e:
            print(f"\n❌ EXCEPTION in {test_name}: {e}")
            results.append((test_name, False))
    
    # Summary
    print("\n" + "="*80)
    print("📊 TEST SUMMARY")
    print("="*80)
    
    passed = sum(1 for _, result in results if result)
    failed = len(results) - passed
    
    for test_name, result in results:
        status = "✅ PASS" if result else "❌ FAIL"
        print(f"{status}: {test_name}")
    
    print("\n" + "="*80)
    print(f"Total: {passed}/{len(results)} tests passed")
    print("="*80)
    
    if failed == 0:
        print("\n🎉 All tests passed!")
        return 0
    else:
        print(f"\n⚠️  {failed} test(s) failed")
        return 1

if __name__ == "__main__":
    exit_code = run_all_tests()
    sys.exit(exit_code)
