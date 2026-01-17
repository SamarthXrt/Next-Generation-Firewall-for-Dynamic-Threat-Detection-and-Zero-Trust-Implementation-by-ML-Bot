"""
Check feature alignment between model and packet extraction
"""
import joblib

print("="*70)
print("FEATURE ALIGNMENT CHECK")
print("="*70)

# Load model
model = joblib.load('firewall_model_pretrained.pkl')

# Get model's expected features
model_features = list(model['feature_columns'])
print(f"\n✅ MODEL EXPECTS {len(model_features)} FEATURES:")
for i, feat in enumerate(model_features, 1):
    print(f"  {i:2d}. {feat}")

# Features extracted in main.py (from feature_dict)
extracted_features = [
    'flow_duration',
    'tot_fwd_pkts',
    'tot_bwd_pkts',
    'totlen_fwd_pkts',
    'totlen_bwd_pkts',
    'protocol',
    'fwd_pkts_per_s',
    'bwd_pkts_per_s',
    'fwd_bytes_per_s',
    'bwd_bytes_per_s',
    'avg_fwd_pkt_size',
    'avg_bwd_pkt_size',
    'pkt_ratio',
    'byte_ratio',
    'fwd_iat_mean',
    'fwd_iat_std',
    'bwd_iat_mean',
    'bwd_iat_std',
    'syn_count',
    'synack_count',
    'rst_count',
    'fin_count',
    'failed_handshake_rate',
    'ttl_mean',
    'src_unique_dst_ports',
    'src_unique_dst_ips',
    'src_scan_rate',
    'src_fanout',
    'src_pkts_per_s',
    'src_bytes_per_s',
    'dns_query_count',
    'dns_qtype_A_count',
    'dns_qtype_AAAA_count',
    'dns_qtype_TXT_count',
    'icmp_type_8_count',
    'icmp_type_3_count',
]

print(f"\n📦 MAIN.PY EXTRACTS {len(extracted_features)} FEATURES:")
for i, feat in enumerate(extracted_features, 1):
    print(f"  {i:2d}. {feat}")

# Check alignment
print("\n" + "="*70)
print("ALIGNMENT CHECK")
print("="*70)

# Features in model but not extracted
missing = set(model_features) - set(extracted_features)
if missing:
    print(f"\n❌ MISSING from extraction (model needs but not extracted):")
    for feat in missing:
        print(f"  - {feat}")
else:
    print(f"\n✅ All model features are being extracted!")

# Features extracted but not in model
extra = set(extracted_features) - set(model_features)
if extra:
    print(f"\n⚠️  EXTRA features extracted (not used by model):")
    for feat in extra:
        print(f"  - {feat}")

# Check if the features used match
print("\n" + "="*70)
print("FEATURES ACTUALLY USED FOR PREDICTION")
print("="*70)

# Check config.py fallback
print("\nFrom config.py FEATURE_COLUMNS:")
try:
    import config
    config_features = config.FEATURE_COLUMNS
    print(f"  Count: {len(config_features)}")
    for i, feat in enumerate(config_features, 1):
        print(f"  {i:2d}. {feat}")
    
    if config_features == model_features:
        print("\n✅ Config matches model!")
    else:
        print("\n❌ Config does NOT match model!")
        print(f"  Config has {len(config_features)} features")
        print(f"  Model has {len(model_features)} features")
except Exception as e:
    print(f"  Error loading config: {e}")

# Check main.py fallback
print("\nFrom main.py fallback (if model doesn't have feature_columns):")
fallback_features = [
    'flow_duration', 'tot_fwd_pkts', 'tot_bwd_pkts', 'totlen_fwd_pkts', 'totlen_bwd_pkts',
    'fwd_pkts_per_s', 'bwd_pkts_per_s', 'avg_fwd_pkt_size', 'avg_bwd_pkt_size',
    'fwd_iat_mean', 'fwd_iat_std', 'bwd_iat_mean', 'bwd_iat_std',
    'syn_count', 'synack_count', 'rst_count', 'fin_count'
]
print(f"  Count: {len(fallback_features)}")
for i, feat in enumerate(fallback_features, 1):
    print(f"  {i:2d}. {feat}")

if fallback_features == model_features:
    print("\n✅ Fallback matches model!")
else:
    print("\n❌ Fallback does NOT match model!")

print("\n" + "="*70)
print("SUMMARY")
print("="*70)

if set(model_features) == set(fallback_features):
    print("✅ PERFECT ALIGNMENT!")
    print("   Model expects 17 features")
    print("   main.py extracts all required features")
    print("   Fallback uses correct 17 features")
    print("\n   Detection should work correctly!")
else:
    print("❌ MISALIGNMENT DETECTED!")
    print("   Model and extraction don't match")
    print("   Detection may fail!")
    
print("\n" + "="*70)
