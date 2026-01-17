#!/usr/bin/env python3
"""Threat pattern analysis - detailed breakdown"""

import sqlite3
from collections import Counter, defaultdict
from datetime import datetime

conn = sqlite3.connect('data/firewall_attack_log.db')
cursor = conn.cursor()

print("\n📊 THREAT PATTERN ANALYSIS REPORT\n")
print("=" * 70)

# 1. Attack Type Distribution
print("\n[1] ATTACK TYPE DISTRIBUTION")
print("-" * 70)
cursor.execute("SELECT attack_type, COUNT(*) as count FROM attacks GROUP BY attack_type ORDER BY count DESC LIMIT 15")
results = cursor.fetchall()
total = sum(r[1] for r in results)

for attack_type, count in results:
    pct = (count / total) * 100
    bar = "█" * int(pct / 2)
    print(f"  {attack_type:<30} {count:>8} ({pct:>5.1f}%) {bar}")

# 2. Top Source IPs (Attackers)
print("\n[2] TOP ATTACKING SOURCE IPs")
print("-" * 70)
cursor.execute("SELECT src_ip, COUNT(*) as count FROM attacks GROUP BY src_ip ORDER BY count DESC LIMIT 10")
results = cursor.fetchall()

for src_ip, count in results:
    print(f"  {src_ip:<20} {count:>8} attacks")

# 3. Known vs Unknown Attacks
print("\n[3] ATTACK CLASSIFICATION")
print("-" * 70)
cursor.execute("SELECT is_known, COUNT(*) as count FROM attacks GROUP BY is_known")
results = cursor.fetchall()

for is_known, count in results:
    label = "Known Attacks" if is_known else "Unknown/Anomalies"
    pct = (count / total) * 100
    print(f"  {label:<30} {count:>8} ({pct:.1f}%)")

# 4. Protocol Distribution
print("\n[4] PROTOCOL ANALYSIS")
print("-" * 70)
cursor.execute("""
    SELECT protocol, COUNT(*) as count FROM attacks 
    WHERE protocol IS NOT NULL 
    GROUP BY protocol 
    ORDER BY count DESC 
    LIMIT 10
""")
results = cursor.fetchall()

for protocol, count in results:
    pct = (count / total) * 100
    print(f"  {protocol:<20} {count:>8} ({pct:.1f}%)")

# 5. Average Anomaly Scores by Attack Type
print("\n[5] ANOMALY SCORES (by Attack Type)")
print("-" * 70)
cursor.execute("""
    SELECT attack_type, 
           ROUND(AVG(anomaly_score), 3) as avg_anomaly,
           COUNT(*) as count
    FROM attacks 
    WHERE anomaly_score IS NOT NULL
    GROUP BY attack_type 
    ORDER BY avg_anomaly DESC 
    LIMIT 10
""")
results = cursor.fetchall()

for attack_type, avg_score, count in results:
    severity = "CRITICAL" if avg_score > 0.8 else "HIGH" if avg_score > 0.6 else "MEDIUM"
    print(f"  {attack_type:<30} Score: {avg_score:.3f} ({severity}) - {count} cases")

# 6. Confidence Scores
print("\n[6] PREDICTION CONFIDENCE DISTRIBUTION")
print("-" * 70)
cursor.execute("""
    SELECT 
        CASE 
            WHEN prediction_confidence > 0.9 THEN '90-100% (Excellent)'
            WHEN prediction_confidence > 0.8 THEN '80-90% (Very Good)'
            WHEN prediction_confidence > 0.7 THEN '70-80% (Good)'
            WHEN prediction_confidence > 0.6 THEN '60-70% (Fair)'
            ELSE '<60% (Low)'
        END as confidence_range,
        COUNT(*) as count
    FROM attacks
    WHERE prediction_confidence IS NOT NULL
    GROUP BY confidence_range
    ORDER BY count DESC
""")
results = cursor.fetchall()

for conf_range, count in results:
    pct = (count / total) * 100
    bar = "█" * int(pct / 2)
    print(f"  {conf_range:<30} {count:>8} ({pct:>5.1f}%) {bar}")

# 7. Time-based Analysis
print("\n[7] ATTACK TIMELINE (Recent Hour)")
print("-" * 70)
cursor.execute("""
    SELECT timestamp, COUNT(*) as count
    FROM attacks
    GROUP BY DATE(timestamp), HOUR(timestamp)
    ORDER BY timestamp DESC
    LIMIT 12
""")
results = cursor.fetchall()

for timestamp, count in results:
    print(f"  {timestamp:<20} {count:>8} attacks")

print("\n" + "=" * 70)
print("✅ ANALYSIS COMPLETE\n")

conn.close()
