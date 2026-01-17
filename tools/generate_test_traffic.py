"""
Quick script to generate test traffic for firewall testing.
Run this to quickly create test datasets.
"""

from traffic_simulator import generate_traffic
import os

# Create different test scenarios

print("\n" + "="*60)
print("Generating Test Traffic Scenarios")
print("="*60)

# Scenario 1: Balanced test set
print("\n1. Creating balanced test set (balanced_traffic.csv)...")
generate_traffic(
    output_file='balanced_traffic.csv',
    benign=500,
    dos=30,
    bruteforce=20,
    portscan=15,
    unknown=10,
    seed=42
)

# Scenario 2: Attack-heavy (for testing detection accuracy)
print("\n2. Creating attack-heavy test set (attack_heavy.csv)...")
generate_traffic(
    output_file='attack_heavy.csv',
    benign=200,
    dos=100,
    bruteforce=50,
    portscan=30,
    unknown=20,
    seed=42
)

# Scenario 3: Mostly benign (for testing false positives)
print("\n3. Creating benign-heavy test set (benign_heavy.csv)...")
generate_traffic(
    output_file='benign_heavy.csv',
    benign=2000,
    dos=10,
    bruteforce=5,
    portscan=5,
    unknown=5,
    seed=42
)

# Scenario 4: Focus on unknown attacks (for testing anomaly detection)
print("\n4. Creating unknown-attack test set (unknown_focus.csv)...")
generate_traffic(
    output_file='unknown_focus.csv',
    benign=300,
    dos=20,
    bruteforce=10,
    portscan=10,
    unknown=50,  # More unknown attacks
    seed=42
)

print("\n" + "="*60)
print("All test datasets generated successfully!")
print("="*60)
print("\nGenerated files:")
print("  - balanced_traffic.csv: Balanced mix of traffic")
print("  - attack_heavy.csv: Heavy attack scenario")
print("  - benign_heavy.csv: Mostly benign traffic")
print("  - unknown_focus.csv: Focus on unknown attacks")
print("\nYou can now test these files in main.py!")


