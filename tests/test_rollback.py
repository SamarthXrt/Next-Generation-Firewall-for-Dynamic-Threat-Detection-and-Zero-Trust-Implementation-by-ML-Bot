"""
Test Firewall Rollback Functionality
WARNING: Requires admin privileges and safe test environment
"""

import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent))

import firewall_manager
from validators import is_safe_to_block

# Safe test IPs (use your own test network)
TEST_IPS = [
    "192.168.100.100",  # Change to your test network
    "192.168.100.101",
]

def test_rollback():
    """Test blocking and rollback functionality."""
    print("="*80)
    print("🧪 FIREWALL ROLLBACK TEST")
    print("="*80)
    
    # Check admin privileges
    if not firewall_manager.is_admin():
        print("❌ ERROR: This test requires administrator privileges")
        print("   Please run as Administrator (Windows) or with sudo (Linux/macOS)")
        return False
    
    print("\n⚠️  WARNING: This test will modify firewall rules")
    print("   Test IPs:", TEST_IPS)
    
    response = input("\nContinue? (yes/no): ")
    if response.lower() != 'yes':
        print("Test cancelled")
        return False
    
    # Validate test IPs
    print("\n📋 Step 1: Validating test IPs...")
    for ip in TEST_IPS:
        is_safe, msg = is_safe_to_block(ip)
        if not is_safe:
            print(f"❌ Cannot use {ip}: {msg}")
            return False
        print(f"✅ {ip} is safe for testing")
    
    # Block IPs
    print("\n🔒 Step 2: Blocking test IPs...")
    blocked = []
    for ip in TEST_IPS:
        if firewall_manager.add_block_ip_rule(ip):
            print(f"✅ Blocked: {ip}")
            blocked.append(ip)
        else:
            print(f"❌ Failed to block: {ip}")
    
    if not blocked:
        print("❌ No IPs were blocked - test failed")
        return False
    
    # Verify rules exist
    print("\n🔍 Step 3: Verifying rules...")
    for ip in blocked:
        rule_name = f"{firewall_manager.APP_PREFIX}BlockIP_{ip}"
        if firewall_manager.rule_exists(rule_name):
            print(f"✅ Rule exists: {rule_name}")
        else:
            print(f"❌ Rule not found: {rule_name}")
    
    # Test rollback
    print("\n🔄 Step 4: Testing rollback...")
    result = firewall_manager.rollback_last_changes(count=len(blocked))
    
    if result.get('rolled_back', 0) > 0:
        print(f"✅ Rollback successful: {result['rolled_back']} rules removed")
    else:
        print(f"❌ Rollback failed: {result}")
        return False
    
    # Verify rules removed
    print("\n🔍 Step 5: Verifying rollback...")
    all_removed = True
    for ip in blocked:
        rule_name = f"{firewall_manager.APP_PREFIX}BlockIP_{ip}"
        if not firewall_manager.rule_exists(rule_name):
            print(f"✅ Rule removed: {rule_name}")
        else:
            print(f"❌ Rule still exists: {rule_name}")
            all_removed = False
    
    print("\n" + "="*80)
    if all_removed:
        print("🎉 ROLLBACK TEST PASSED")
        print("="*80)
        return True
    else:
        print("⚠️  ROLLBACK TEST FAILED - Some rules not removed")
        print("="*80)
        return False

if __name__ == "__main__":
    print("\n⚠️  IMPORTANT: Update TEST_IPS with safe IPs from your test network")
    print("   Current test IPs:", TEST_IPS)
    print()
    
    success = test_rollback()
    sys.exit(0 if success else 1)
