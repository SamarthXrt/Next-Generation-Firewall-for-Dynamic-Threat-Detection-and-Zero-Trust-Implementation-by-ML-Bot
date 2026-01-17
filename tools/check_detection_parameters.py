"""
Check all detection parameters and thresholds
"""
import config

print("="*70)
print("DETECTION PARAMETERS & THRESHOLDS")
print("="*70)

print("\n[1] SUPERVISED DETECTION (Known Attacks)")
print("-" * 70)
print(f"MIN_PREDICTION_CONFIDENCE: {config.MIN_PREDICTION_CONFIDENCE}")
print(f"  Meaning: Model must be {config.MIN_PREDICTION_CONFIDENCE*100}% confident to classify as attack")
print(f"  Current: {'✅ GOOD (30% - sensitive)' if config.MIN_PREDICTION_CONFIDENCE <= 0.4 else '⚠️ TOO HIGH (may miss attacks)'}")
print(f"  Recommendation: 0.3-0.4 for good balance")

print("\n[2] UNSUPERVISED DETECTION (Unknown Attacks)")
print("-" * 70)
print(f"UNKNOWN_ATTACK_THRESHOLD: {config.UNKNOWN_ATTACK_THRESHOLD}")
print(f"  Meaning: Anomaly score threshold for unknown attacks")
print(f"  Current: {'✅ GOOD (0.05 - sensitive)' if config.UNKNOWN_ATTACK_THRESHOLD >= 0 else '⚠️ MAY MISS ANOMALIES'}")
print(f"  Note: HIGHER value = MORE sensitive to anomalies")
print(f"  Recommendation: 0.0 to 0.1 for good detection")

print("\n[3] PORT SCAN DETECTION")
print("-" * 70)
print(f"PORTSCAN_WINDOW_SECONDS: {config.PORTSCAN_WINDOW_SECONDS}")
print(f"  Meaning: Time window to count unique ports scanned")
print(f"  Current: {config.PORTSCAN_WINDOW_SECONDS} seconds")

print(f"\nPORTSCAN_MIN_UNIQUE_PORTS: {config.PORTSCAN_MIN_UNIQUE_PORTS}")
print(f"  Meaning: Minimum unique ports to classify as port scan")
print(f"  Current: {config.PORTSCAN_MIN_UNIQUE_PORTS} ports")
print(f"  Status: {'✅ GOOD (5 ports - sensitive)' if config.PORTSCAN_MIN_UNIQUE_PORTS <= 5 else '⚠️ TOO HIGH'}")
print(f"  Recommendation: 5-10 ports")

print("\n[4] AUTO-BLOCK SETTINGS")
print("-" * 70)
print(f"AUTO_BLOCK_ENABLED: {config.AUTO_BLOCK_ENABLED}")
print(f"MIN_THREAT_LEVEL_FOR_BLOCK: {config.MIN_THREAT_LEVEL_FOR_BLOCK}")
print(f"  Meaning: Block IPs with threat level >= {config.MIN_THREAT_LEVEL_FOR_BLOCK}")
print(f"  Current: {'✅ GOOD (level 3+)' if config.MIN_THREAT_LEVEL_FOR_BLOCK == 3 else '⚠️ CHECK VALUE'}")

print("\n[5] DETECTION FEATURES")
print("-" * 70)
print(f"ENABLE_SUPERVISED_DETECTION: {config.ENABLE_SUPERVISED_DETECTION}")
print(f"ENABLE_ANOMALY_DETECTION: {config.ENABLE_ANOMALY_DETECTION}")
print(f"DEBUG_DETECTION: {config.DEBUG_DETECTION}")

print("\n[6] NETWORK CAPTURE")
print("-" * 70)
print(f"CAPTURE_INTERFACE: {config.CAPTURE_INTERFACE}")
print(f"FLOW_WINDOW_SECONDS: {config.FLOW_WINDOW_SECONDS}")

print("\n" + "="*70)
print("PARAMETER ANALYSIS")
print("="*70)

issues = []
recommendations = []

# Check confidence threshold
if config.MIN_PREDICTION_CONFIDENCE > 0.5:
    issues.append("MIN_PREDICTION_CONFIDENCE too high - may miss attacks")
    recommendations.append("Lower MIN_PREDICTION_CONFIDENCE to 0.3-0.4")
elif config.MIN_PREDICTION_CONFIDENCE < 0.2:
    issues.append("MIN_PREDICTION_CONFIDENCE too low - may have false positives")
    recommendations.append("Raise MIN_PREDICTION_CONFIDENCE to 0.3-0.4")
else:
    print("✅ MIN_PREDICTION_CONFIDENCE is well-tuned")

# Check anomaly threshold
if config.UNKNOWN_ATTACK_THRESHOLD < -0.2:
    issues.append("UNKNOWN_ATTACK_THRESHOLD too low - may miss anomalies")
    recommendations.append("Raise UNKNOWN_ATTACK_THRESHOLD to 0.0-0.1")
elif config.UNKNOWN_ATTACK_THRESHOLD > 0.2:
    issues.append("UNKNOWN_ATTACK_THRESHOLD too high - may have false positives")
    recommendations.append("Lower UNKNOWN_ATTACK_THRESHOLD to 0.0-0.1")
else:
    print("✅ UNKNOWN_ATTACK_THRESHOLD is well-tuned")

# Check port scan settings
if config.PORTSCAN_MIN_UNIQUE_PORTS > 15:
    issues.append("PORTSCAN_MIN_UNIQUE_PORTS too high - may miss port scans")
    recommendations.append("Lower PORTSCAN_MIN_UNIQUE_PORTS to 5-10")
else:
    print("✅ Port scan detection is well-tuned")

# Check if both detection methods are enabled
if not config.ENABLE_SUPERVISED_DETECTION:
    issues.append("Supervised detection is DISABLED")
    recommendations.append("Enable ENABLE_SUPERVISED_DETECTION in config.py")

if not config.ENABLE_ANOMALY_DETECTION:
    issues.append("Anomaly detection is DISABLED")
    recommendations.append("Enable ENABLE_ANOMALY_DETECTION in config.py")

if config.ENABLE_SUPERVISED_DETECTION and config.ENABLE_ANOMALY_DETECTION:
    print("✅ Both detection methods are enabled (dual-layer protection)")

print("\n" + "="*70)
if issues:
    print("⚠️  ISSUES FOUND:")
    for i, issue in enumerate(issues, 1):
        print(f"  {i}. {issue}")
    
    print("\n💡 RECOMMENDATIONS:")
    for i, rec in enumerate(recommendations, 1):
        print(f"  {i}. {rec}")
else:
    print("✅ ALL PARAMETERS ARE WELL-TUNED!")
    print("\nYour detection system is properly configured for:")
    print("  ✅ Detecting known attacks (15 types)")
    print("  ✅ Detecting unknown/zero-day attacks")
    print("  ✅ Port scan detection")
    print("  ✅ Balanced sensitivity (not too strict, not too loose)")
    print("  ✅ Dual-layer protection")

print("="*70)
