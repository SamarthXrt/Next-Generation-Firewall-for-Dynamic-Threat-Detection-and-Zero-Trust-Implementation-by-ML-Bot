"""
Check all CSV files for the 17 required features
"""
import pandas as pd
import os

csv_files = [
    'cic_ids_small.csv',
    'balanced_traffic.csv',
    'attack_heavy.csv',
    'benign_heavy.csv',
    'MachineLearningCVE/Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv',
    'MachineLearningCVE/Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv',
    'MachineLearningCVE/Monday-WorkingHours.pcap_ISCX.csv',
]

required = [
    "flow_duration", "tot_fwd_pkts", "tot_bwd_pkts", "totlen_fwd_pkts", "totlen_bwd_pkts",
    "fwd_pkts_per_s", "bwd_pkts_per_s", "avg_fwd_pkt_size", "avg_bwd_pkt_size",
    "fwd_iat_mean", "fwd_iat_std", "bwd_iat_mean", "bwd_iat_std",
    "syn_count", "synack_count", "rst_count", "fin_count"
]

print("="*70)
print("CHECKING ALL CSV FILES FOR 17 FEATURES")
print("="*70)

for csv_file in csv_files:
    if not os.path.exists(csv_file):
        print(f"\n❌ {csv_file} - NOT FOUND")
        continue
    
    try:
        df = pd.read_csv(csv_file, nrows=1)
        missing = [f for f in required if f not in df.columns]
        
        if not missing:
            print(f"\n✅ {csv_file}")
            print(f"   Has all 17 features! ({len(df.columns)} total columns)")
            print(f"   Rows: {len(pd.read_csv(csv_file))}")
        else:
            print(f"\n⚠️  {csv_file}")
            print(f"   Missing {len(missing)} features: {missing[:3]}...")
    except Exception as e:
        print(f"\n❌ {csv_file} - ERROR: {e}")

print("\n" + "="*70)
print("RECOMMENDATION")
print("="*70)
print("\nUse one of the ✅ files above for training with:")
print("  python train.py --csv <filename> --out firewall_model_pretrained.pkl")
