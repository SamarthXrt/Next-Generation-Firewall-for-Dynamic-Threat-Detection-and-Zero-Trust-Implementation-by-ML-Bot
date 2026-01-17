"""
Check what columns are in the training CSV
"""
import pandas as pd

csv_file = 'cic_ids_small.csv'

print("="*70)
print(f"CHECKING COLUMNS IN: {csv_file}")
print("="*70)

try:
    df = pd.read_csv(csv_file, nrows=5)
    
    print(f"\nTotal columns: {len(df.columns)}")
    print("\nAll columns:")
    for i, col in enumerate(df.columns, 1):
        print(f"  {i:3d}. {col}")
    
    # Check for required 17 features
    required = [
        "flow_duration", "tot_fwd_pkts", "tot_bwd_pkts", "totlen_fwd_pkts", "totlen_bwd_pkts",
        "fwd_pkts_per_s", "bwd_pkts_per_s", "avg_fwd_pkt_size", "avg_bwd_pkt_size",
        "fwd_iat_mean", "fwd_iat_std", "bwd_iat_mean", "bwd_iat_std",
        "syn_count", "synack_count", "rst_count", "fin_count"
    ]
    
    print("\n" + "="*70)
    print("CHECKING FOR 17 REQUIRED FEATURES")
    print("="*70)
    
    missing = []
    present = []
    
    for feat in required:
        if feat in df.columns:
            present.append(feat)
            print(f"  ✅ {feat}")
        else:
            missing.append(feat)
            print(f"  ❌ {feat} - MISSING")
    
    print(f"\n✅ Present: {len(present)}/17")
    print(f"❌ Missing: {len(missing)}/17")
    
    if missing:
        print("\n⚠️  WARNING: CSV is missing required features!")
        print("   You need to either:")
        print("   1. Use a CSV that has all 17 features")
        print("   2. Compute the missing features from raw data")
        print("   3. Use the 6-feature model (lower accuracy)")
    else:
        print("\n✅ CSV has all required features! Ready to train.")
        
except FileNotFoundError:
    print(f"\n❌ File not found: {csv_file}")
except Exception as e:
    print(f"\n❌ Error: {e}")
