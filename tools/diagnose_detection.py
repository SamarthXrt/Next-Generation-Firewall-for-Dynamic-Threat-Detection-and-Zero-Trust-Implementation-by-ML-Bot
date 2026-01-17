"""
Diagnostic script to check why detection is not working.
"""

import os
import sys

def check_config():
    """Check configuration settings."""
    print("\n1️⃣ Checking Configuration...")
    import config
    
    print(f"   ENABLE_INTERNAL_ALERTS: {getattr(config, 'ENABLE_INTERNAL_ALERTS', 'NOT SET')}")
    print(f"   MIN_PREDICTION_CONFIDENCE: {getattr(config, 'MIN_PREDICTION_CONFIDENCE', 'NOT SET')}")
    print(f"   PORTSCAN_MIN_UNIQUE_PORTS: {getattr(config, 'PORTSCAN_MIN_UNIQUE_PORTS', 'NOT SET')}")
    print(f"   ENABLE_SUPERVISED_DETECTION: {getattr(config, 'ENABLE_SUPERVISED_DETECTION', 'NOT SET')}")
    print(f"   ENABLE_ANOMALY_DETECTION: {getattr(config, 'ENABLE_ANOMALY_DETECTION', 'NOT SET')}")
    print(f"   MODEL_FILE: {getattr(config, 'MODEL_FILE', 'NOT SET')}")
    
    # Check if model exists
    model_path = getattr(config, 'MODEL_FILE', '')
    if os.path.exists(model_path):
        print(f"   ✅ Model file exists")
    else:
        print(f"   ❌ Model file NOT FOUND: {model_path}")


def check_model():
    """Check if model loads correctly."""
    print("\n2️⃣ Checking Model...")
    import config
    import joblib
    
    try:
        model_path = config.MODEL_FILE
        if not os.path.exists(model_path):
            print(f"   ❌ Model not found: {model_path}")
            return
        
        bundle = joblib.load(model_path)
        print(f"   ✅ Model loaded")
        print(f"   Keys: {list(bundle.keys())}")
        
        if 'label_encoder' in bundle:
            classes = list(bundle['label_encoder'].classes_)
            print(f"   Attack types: {classes}")
        
        if 'feature_columns' in bundle:
            print(f"   Features: {len(bundle['feature_columns'])}")
        
    except Exception as e:
        print(f"   ❌ Error loading model: {e}")


def check_network_interfaces():
    """Check available network interfaces."""
    print("\n3️⃣ Checking Network Interfaces...")
    try:
        import scapy.all as scapy
        
        interfaces = scapy.get_if_list()
        print(f"   Available interfaces: {len(interfaces)}")
        for iface in interfaces:
            try:
                addr = scapy.get_if_addr(iface)
                print(f"   - {iface}: {addr}")
            except:
                print(f"   - {iface}: (no IP)")
        
        # Check default interface
        try:
            default = scapy.conf.iface
            print(f"   Default interface: {default}")
        except:
            pass
            
    except Exception as e:
        print(f"   ❌ Error: {e}")


def test_packet_capture():
    """Test if packet capture works."""
    print("\n4️⃣ Testing Packet Capture (5 seconds)...")
    print("   Capturing packets... (generate some traffic)")
    
    try:
        import scapy.all as scapy
        
        packets = []
        def capture_packet(pkt):
            packets.append(pkt)
        
        # Capture for 5 seconds
        scapy.sniff(prn=capture_packet, timeout=5, store=False)
        
        print(f"   ✅ Captured {len(packets)} packets")
        
        if packets:
            # Show sample
            for i, pkt in enumerate(packets[:5]):
                if scapy.IP in pkt:
                    src = pkt[scapy.IP].src
                    dst = pkt[scapy.IP].dst
                    proto = pkt[scapy.IP].proto
                    print(f"      {i+1}. {src} → {dst} (proto: {proto})")
        else:
            print("   ⚠️ No packets captured!")
            print("   Possible issues:")
            print("   - Run as Administrator")
            print("   - Check if Npcap/WinPcap is installed")
            print("   - Try specifying interface manually")
            
    except Exception as e:
        print(f"   ❌ Capture error: {e}")
        print("   Make sure to run as Administrator!")


def check_logs():
    """Check recent log entries."""
    print("\n5️⃣ Checking Logs...")
    
    log_files = ['logs/detection.log', 'logs/errors.log']
    
    for log_file in log_files:
        if os.path.exists(log_file):
            print(f"\n   📄 {log_file}:")
            try:
                with open(log_file, 'r') as f:
                    lines = f.readlines()
                    # Show last 10 lines
                    for line in lines[-10:]:
                        print(f"      {line.strip()}")
            except Exception as e:
                print(f"      Error reading: {e}")
        else:
            print(f"   ⚠️ {log_file} not found")


def main():
    print("=" * 60)
    print("🔍 DETECTION DIAGNOSTIC")
    print("=" * 60)
    
    check_config()
    check_model()
    check_network_interfaces()
    test_packet_capture()
    check_logs()
    
    print("\n" + "=" * 60)
    print("📋 RECOMMENDATIONS")
    print("=" * 60)
    print("""
1. Make sure to run as Administrator (required for packet capture)
2. Ensure Npcap is installed (https://npcap.com/)
3. Check that monitoring is started in the GUI
4. Scan the firewall machine's IP, not localhost
5. Check if ENABLE_INTERNAL_ALERTS is True in config.py
6. Lower MIN_PREDICTION_CONFIDENCE if needed (try 0.30)
""")


if __name__ == '__main__':
    main()
