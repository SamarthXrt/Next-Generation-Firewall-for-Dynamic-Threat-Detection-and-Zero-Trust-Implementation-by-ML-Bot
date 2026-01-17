"""
Generate REAL attack traffic that should be detected
Run this WHILE the GUI is monitoring to see if detection works
"""
import socket
import time
import random

print("="*60)
print("ATTACK SIMULATION TEST")
print("="*60)
print("\nMake sure the GUI is running and monitoring is started!")
print("This will generate suspicious traffic patterns...")
input("Press Enter to start the test...")

# Test 1: Port Scan Simulation (many connections to different ports)
print("\n[TEST 1] Simulating Port Scan pattern...")
print("Attempting connections to multiple ports (will fail, that's expected)")

target = "127.0.0.1"  # localhost
ports_to_scan = [80, 443, 8080, 3306, 5432, 22, 21, 23, 25, 110, 3389, 5900, 8000, 8888, 9000]

for port in ports_to_scan:
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(0.1)
        sock.connect((target, port))
        sock.close()
        print(f"  ✓ Connected to port {port}")
    except:
        print(f"  ✗ Port {port} closed (expected)")
    time.sleep(0.05)  # Small delay between attempts

print("\n[TEST 2] Simulating rapid connection attempts (DDoS-like)...")
# Test 2: Rapid connections (DDoS-like pattern)
for i in range(30):
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(0.05)
        sock.connect((target, 80))
        sock.close()
    except:
        pass
    time.sleep(0.01)  # Very fast

print("\n[TEST 3] Generating normal traffic for comparison...")
# Test 3: Normal-looking traffic
try:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(1)
    sock.connect(("8.8.8.8", 53))  # Google DNS
    sock.close()
    print("  ✓ Normal DNS connection")
except:
    print("  ✗ Could not connect (check internet)")

print("\n" + "="*60)
print("TEST COMPLETE!")
print("="*60)
print("\nCheck the GUI now:")
print("  1. Look at the 'Threats Detected' counter - should be > 0")
print("  2. Check the packet list - should show attack classifications")
print("  3. Look at '🟡 LOW RISK THREATS' panel for detected threats")
print("  4. Click '📊 Model Statistics' to see detection stats")
print("\nIf you see detections, the system is working! ✓")
