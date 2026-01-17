#!/usr/bin/env python3
"""
Quick test script to verify desktop notifications are working
"""

import sys
import os
import time

# Add src directory to path
sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'src'))

def test_desktop_notifier():
    """Test desktop notifier directly"""
    print("\n" + "="*60)
    print("Testing Desktop Notifier...")
    print("="*60)
    
    try:
        from bot.desktop_notifier import get_desktop_notifier
        
        notifier = get_desktop_notifier()
        
        # Test alert data
        alert_data = {
            'priority': 'HIGH',
            'attack_type': 'Test Attack',
            'src_ip': '192.168.1.100',
            'dst_ip': '192.168.1.1',
            'confidence': 0.85,
            'threat_level': 3,
            'enrichment_data': {'country': 'Test Country'}
        }
        
        print("\nSending test notification via desktop_notifier.notify()...")
        notifier.notify(alert_data)
        
        print("✓ Notification sent (check for Windows toast and hear a beep)")
        time.sleep(1)
        return True
        
    except Exception as e:
        print(f"✗ Desktop notifier test failed: {e}")
        import traceback
        traceback.print_exc()
        return False


def test_alert_bot():
    """Test alert bot"""
    print("\n" + "="*60)
    print("Testing Alert Bot...")
    print("="*60)
    
    try:
        import config
        from attack_logger import AttackLogger
        from bot.alert_bot import get_alert_bot
        
        # Initialize logger
        logger = AttackLogger()
        
        # Get or create alert bot
        alert_bot = get_alert_bot(config, logger)
        
        if alert_bot is None:
            print("Alert bot not available")
            return False
        
        # Start if not running
        if not alert_bot.running:
            alert_bot.start()
            print("Alert bot started")
        
        time.sleep(0.5)
        
        # Submit a test threat
        print("\nSubmitting test threat to alert bot...")
        alert_bot.submit_threat({
            'attack_type': 'Test DoS Attack',
            'src_ip': '203.0.113.50',
            'dst_ip': '192.168.1.1',
            'protocol': 'TCP',
            'sport': 54321,
            'dport': 80,
            'prediction_confidence': 0.95,
            'threat_level': 10,
            'anomaly_score': -0.5,
            'tot_fwd_pkts': 1000,
            'tot_bwd_pkts': 0,
            'totlen_fwd_pkts': 50000,
            'totlen_bwd_pkts': 0,
            'flow_duration': 5000
        })
        
        print("✓ Threat submitted to alert bot")
        
        # Wait for processing
        time.sleep(2)
        
        # Check stats
        stats = alert_bot.get_stats()
        print(f"\nAlert Bot Stats:")
        print(f"  Total alerts: {stats['total_alerts']}")
        print(f"  Critical alerts: {stats['critical_alerts']}")
        print(f"  High alerts: {stats['high_alerts']}")
        print(f"  Queue size: {stats['queue_size']}")
        
        return True
        
    except Exception as e:
        print(f"✗ Alert bot test failed: {e}")
        import traceback
        traceback.print_exc()
        return False


if __name__ == '__main__':
    print("\n" + "="*60)
    print("NOTIFICATION SYSTEM TEST")
    print("="*60)
    
    results = {}
    
    # Test 1: Desktop notifier
    results['desktop_notifier'] = test_desktop_notifier()
    
    time.sleep(1)
    
    # Test 2: Alert bot
    results['alert_bot'] = test_alert_bot()
    
    # Summary
    print("\n" + "="*60)
    print("TEST SUMMARY")
    print("="*60)
    for test_name, passed in results.items():
        status = "✓ PASSED" if passed else "✗ FAILED"
        print(f"{test_name}: {status}")
    
    all_passed = all(results.values())
    if all_passed:
        print("\n✓ All notification tests passed!")
    else:
        print("\n✗ Some tests failed. Check errors above.")
    
    sys.exit(0 if all_passed else 1)
