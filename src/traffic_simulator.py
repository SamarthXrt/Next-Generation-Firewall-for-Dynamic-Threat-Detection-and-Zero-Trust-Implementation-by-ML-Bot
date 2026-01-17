"""
Network Traffic Simulator for Firewall ML Testing
Generates realistic network traffic data (benign and attacks) for testing the firewall system.

Usage:
    python traffic_simulator.py --output test_traffic.csv --benign 1000 --dos 50 --bruteforce 30 --portscan 20 --unknown 10

This creates a CSV file with network flow data that can be analyzed by main.py
"""

import argparse
import pandas as pd
import numpy as np
import random
from datetime import datetime

# Protocol types
PROTOCOLS = ['TCP', 'UDP', 'ICMP']

# IP ranges for simulation
BENIGN_IP_RANGES = [
    ('192.168.1.', 100, 200),  # Internal network
    ('10.0.0.', 50, 150),
    ('172.16.1.', 1, 50)
]

ATTACKER_IP_RANGES = [
    ('203.0.113.', 1, 50),  # Public attacker IPs
    ('198.51.100.', 1, 30),
    ('192.0.2.', 1, 20)
]

TARGET_IP = '192.168.1.10'  # Target server IP

def generate_ip(ranges):
    """Generate a random IP address from given ranges."""
    network, start, end = random.choice(ranges)
    return network + str(random.randint(start, end))

def generate_benign_traffic(count):
    """Generate benign (normal) network traffic."""
    data = []
    
    for i in range(count):
        # Normal traffic characteristics
        # Short to medium duration flows
        flow_duration = random.randint(100, 5000)
        
        # Balanced packet counts (normal request/response)
        tot_fwd_pkts = random.randint(3, 20)
        tot_bwd_pkts = random.randint(2, 15)
        
        # Normal packet sizes
        totlen_fwd_pkts = random.uniform(200, 5000)
        totlen_bwd_pkts = random.uniform(150, 8000)
        
        # Mostly TCP for web traffic
        protocol = random.choices(PROTOCOLS, weights=[0.7, 0.2, 0.1])[0]
        
        data.append({
            'flow_duration': flow_duration,
            'tot_fwd_pkts': tot_fwd_pkts,
            'tot_bwd_pkts': tot_bwd_pkts,
            'totlen_fwd_pkts': round(totlen_fwd_pkts, 2),
            'totlen_bwd_pkts': round(totlen_bwd_pkts, 2),
            'protocol': protocol,
            'src_ip': generate_ip(BENIGN_IP_RANGES),
            'dst_ip': TARGET_IP,
            'label': 'BENIGN'
        })
    
    return data

def generate_dos_attack(count):
    """Generate DoS (Denial of Service) attack traffic."""
    data = []
    
    for i in range(count):
        # DoS characteristics: long duration, many packets from attacker, few responses
        flow_duration = random.randint(100000, 500000)  # Very long flows
        
        # Massive packet flood from attacker
        tot_fwd_pkts = random.randint(500, 5000)
        tot_bwd_pkts = random.randint(1, 10)  # Very few responses
        
        # Large forward packets, small backward
        totlen_fwd_pkts = random.uniform(500000, 5000000)
        totlen_bwd_pkts = random.uniform(100, 5000)
        
        protocol = random.choice(['TCP', 'UDP'])  # Common DoS protocols
        
        data.append({
            'flow_duration': flow_duration,
            'tot_fwd_pkts': tot_fwd_pkts,
            'tot_bwd_pkts': tot_bwd_pkts,
            'totlen_fwd_pkts': round(totlen_fwd_pkts, 2),
            'totlen_bwd_pkts': round(totlen_bwd_pkts, 2),
            'protocol': protocol,
            'src_ip': generate_ip(ATTACKER_IP_RANGES),
            'dst_ip': TARGET_IP,
            'label': 'DoS'
        })
    
    return data

def generate_bruteforce_attack(count):
    """Generate BruteForce attack traffic (repeated login attempts)."""
    data = []
    
    # Use fewer attacker IPs to simulate focused attack
    attacker_ips = [generate_ip(ATTACKER_IP_RANGES) for _ in range(min(5, count))]
    
    for i in range(count):
        # BruteForce: short duration, many small packets
        flow_duration = random.randint(50, 500)
        
        # Many small authentication packets
        tot_fwd_pkts = random.randint(50, 200)
        tot_bwd_pkts = random.randint(1, 5)  # Few responses (failed attempts)
        
        # Small packet sizes (authentication data)
        totlen_fwd_pkts = random.uniform(500, 3000)
        totlen_bwd_pkts = random.uniform(50, 500)  # Error responses
        
        protocol = 'TCP'  # BruteForce typically uses TCP
        
        # Same attacker IP makes multiple attempts
        src_ip = random.choice(attacker_ips)
        
        data.append({
            'flow_duration': flow_duration,
            'tot_fwd_pkts': tot_fwd_pkts,
            'tot_bwd_pkts': tot_bwd_pkts,
            'totlen_fwd_pkts': round(totlen_fwd_pkts, 2),
            'totlen_bwd_pkts': round(totlen_bwd_pkts, 2),
            'protocol': protocol,
            'src_ip': src_ip,
            'dst_ip': TARGET_IP,
            'label': 'BruteForce'
        })
    
    return data

def generate_portscan_attack(count):
    """Generate PortScan attack traffic (scanning multiple ports)."""
    data = []
    
    # Few attacker IPs scanning many ports
    attacker_ips = [generate_ip(ATTACKER_IP_RANGES) for _ in range(min(3, count))]
    
    for i in range(count):
        # PortScan: very short duration, minimal packets
        flow_duration = random.randint(20, 100)
        
        # Minimal packets per port
        tot_fwd_pkts = random.randint(1, 5)
        tot_bwd_pkts = random.randint(0, 2)  # Sometimes no response
        
        # Very small packets (just connection attempts)
        totlen_fwd_pkts = random.uniform(100, 500)
        totlen_bwd_pkts = random.uniform(0, 300)
        
        protocol = random.choice(['TCP', 'UDP'])
        
        src_ip = random.choice(attacker_ips)
        
        data.append({
            'flow_duration': flow_duration,
            'tot_fwd_pkts': tot_fwd_pkts,
            'tot_bwd_pkts': tot_bwd_pkts,
            'totlen_fwd_pkts': round(totlen_fwd_pkts, 2),
            'totlen_bwd_pkts': round(totlen_bwd_pkts, 2),
            'protocol': protocol,
            'src_ip': src_ip,
            'dst_ip': TARGET_IP,
            'label': 'PortScan'
        })
    
    return data

def generate_unknown_attack(count):
    """Generate unknown/novel attack patterns for testing anomaly detection.
    These should be different from known attacks but still suspicious."""
    data = []
    
    for i in range(count):
        # Novel attack patterns - mix of unusual characteristics
        attack_type = random.choice(['stealth', 'low_rate', 'protocol_abuse'])
        
        if attack_type == 'stealth':
            # Very slow, low-rate attack trying to evade detection
            flow_duration = random.randint(50000, 200000)
            tot_fwd_pkts = random.randint(10, 50)  # Low packet count
            tot_bwd_pkts = random.randint(5, 20)
            totlen_fwd_pkts = random.uniform(1000, 50000)  # Medium sizes
            totlen_bwd_pkts = random.uniform(500, 30000)
            protocol = random.choice(['TCP', 'UDP', 'ICMP'])
        
        elif attack_type == 'low_rate':
            # Intermittent bursts - pattern anomaly
            flow_duration = random.randint(10000, 30000)
            tot_fwd_pkts = random.randint(100, 300)  # Moderate packets
            tot_bwd_pkts = random.randint(1, 5)  # Very asymmetric
            totlen_fwd_pkts = random.uniform(10000, 100000)
            totlen_bwd_pkts = random.uniform(50, 1000)
            protocol = 'UDP'  # UDP flood variant
        
        else:  # protocol_abuse
            # Unusual protocol usage patterns
            flow_duration = random.randint(1000, 5000)
            tot_fwd_pkts = random.randint(30, 100)
            tot_bwd_pkts = random.randint(0, 2)  # Almost no responses
            totlen_fwd_pkts = random.uniform(5000, 50000)
            totlen_bwd_pkts = random.uniform(0, 500)
            protocol = random.choice(['ICMP', 'UDP'])  # Protocol abuse
        
        data.append({
            'flow_duration': flow_duration,
            'tot_fwd_pkts': tot_fwd_pkts,
            'tot_bwd_pkts': tot_bwd_pkts,
            'totlen_fwd_pkts': round(totlen_fwd_pkts, 2),
            'totlen_bwd_pkts': round(totlen_bwd_pkts, 2),
            'protocol': protocol,
            'src_ip': generate_ip(ATTACKER_IP_RANGES),
            'dst_ip': TARGET_IP,
            'label': 'UNKNOWN'  # Should be detected by anomaly detector
        })
    
    return data

def generate_traffic(output_file, benign=1000, dos=50, bruteforce=30, portscan=20, unknown=10, seed=None):
    """Generate comprehensive traffic dataset."""
    if seed is not None:
        random.seed(seed)
        np.random.seed(seed)
    
    print("="*60)
    print("Network Traffic Simulator")
    print("="*60)
    print(f"Generating traffic samples...")
    print(f"  Benign traffic: {benign}")
    print(f"  DoS attacks: {dos}")
    print(f"  BruteForce attacks: {bruteforce}")
    print(f"  PortScan attacks: {portscan}")
    print(f"  Unknown attacks: {unknown}")
    print(f"  Total samples: {benign + dos + bruteforce + portscan + unknown}")
    print("="*60)
    
    all_data = []
    
    # Generate each traffic type
    if benign > 0:
        print("Generating benign traffic...")
        all_data.extend(generate_benign_traffic(benign))
    
    if dos > 0:
        print("Generating DoS attacks...")
        all_data.extend(generate_dos_attack(dos))
    
    if bruteforce > 0:
        print("Generating BruteForce attacks...")
        all_data.extend(generate_bruteforce_attack(bruteforce))
    
    if portscan > 0:
        print("Generating PortScan attacks...")
        all_data.extend(generate_portscan_attack(portscan))
    
    if unknown > 0:
        print("Generating unknown attack patterns...")
        all_data.extend(generate_unknown_attack(unknown))
    
    # Shuffle data to mix attack and benign traffic
    random.shuffle(all_data)
    
    # Create DataFrame
    df = pd.DataFrame(all_data)
    
    # Reorder columns to match expected format
    column_order = [
        'flow_duration',
        'tot_fwd_pkts',
        'tot_bwd_pkts',
        'totlen_fwd_pkts',
        'totlen_bwd_pkts',
        'protocol',
        'src_ip',
        'dst_ip',
        'label'
    ]
    df = df[column_order]
    
    # Save to CSV
    df.to_csv(output_file, index=False)
    
    print(f"\nTraffic simulation complete!")
    print(f"Saved to: {output_file}")
    print(f"Total rows: {len(df)}")
    print("\nTraffic breakdown:")
    print(df['label'].value_counts().to_string())
    print("="*60)
    
    return df

def main():
    parser = argparse.ArgumentParser(
        description='Generate simulated network traffic for firewall testing'
    )
    parser.add_argument(
        '--output', '-o',
        default='simulated_traffic.csv',
        help='Output CSV filename (default: simulated_traffic.csv)'
    )
    parser.add_argument(
        '--benign', '-b',
        type=int,
        default=1000,
        help='Number of benign traffic samples (default: 1000)'
    )
    parser.add_argument(
        '--dos',
        type=int,
        default=50,
        help='Number of DoS attack samples (default: 50)'
    )
    parser.add_argument(
        '--bruteforce', '-bf',
        type=int,
        default=30,
        help='Number of BruteForce attack samples (default: 30)'
    )
    parser.add_argument(
        '--portscan', '-ps',
        type=int,
        default=20,
        help='Number of PortScan attack samples (default: 20)'
    )
    parser.add_argument(
        '--unknown', '-u',
        type=int,
        default=10,
        help='Number of unknown attack samples (default: 10)'
    )
    parser.add_argument(
        '--seed',
        type=int,
        default=None,
        help='Random seed for reproducibility (default: None)'
    )
    
    args = parser.parse_args()
    
    generate_traffic(
        output_file=args.output,
        benign=args.benign,
        dos=args.dos,
        bruteforce=args.bruteforce,
        portscan=args.portscan,
        unknown=args.unknown,
        seed=args.seed
    )

if __name__ == '__main__':
    main()


