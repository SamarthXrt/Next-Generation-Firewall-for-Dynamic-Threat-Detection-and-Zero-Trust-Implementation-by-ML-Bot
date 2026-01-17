"""
Generate test attack traffic to verify firewall detection.
Run this while the firewall is monitoring.
"""
import socket
import time
import sys

def port_scan_test(target_ip, ports=range(1, 51)):
    """Simulate a port scan by connecting to multiple ports."""
    print(f"[*] Starting port scan test against {target_ip}")
    print(f"[*] Scanning {len(list(ports))} ports...")
    
    for port in ports:
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(0.1)
            result = sock.connect_ex((target_ip, port))
            sock.close()
            if result == 0:
                print(f"    Port {port}: OPEN")
        except Exception as e:
            pass
        time.sleep(0.05)  # Small delay between scans
    
    print("[*] Port scan complete")

def syn_flood_test(target_ip, target_port=80, count=100):
    """Generate many connection attempts (simulated SYN flood)."""
    print(f"[*] Starting connection flood test to {target_ip}:{target_port}")
    
    for i in range(count):
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(0.05)
            sock.connect_ex((target_ip, target_port))
            sock.close()
        except:
            pass
        if i % 20 == 0:
            print(f"    Sent {i}/{count} connections...")
    
    print("[*] Connection flood complete")

if __name__ == "__main__":
    # Default target - change this to your gateway or another device
    target = sys.argv[1] if len(sys.argv) > 1 else "10.164.165.1"
    
    print("=" * 50)
    print("FIREWALL ATTACK DETECTION TEST")
    print("=" * 50)
    print(f"Target: {target}")
    print()
    
    # Test 1: Port scan
    print("\n[TEST 1] Port Scan Detection")
    port_scan_test(target, range(1, 51))
    
    time.sleep(2)
    
    # Test 2: Connection flood
    print("\n[TEST 2] Connection Flood Detection")
    syn_flood_test(target, 80, 50)
    
    print("\n" + "=" * 50)
    print("Tests complete! Check firewall for detections.")
    print("=" * 50)
