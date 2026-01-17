"""
Check what columns the CICIDS2017 dataset has
"""
import pandas as pd

csv_file = 'MachineLearningCVE/Monday-WorkingHours.pcap_ISCX.csv'

print("="*70)
print(f"CICIDS2017 DATASET COLUMNS")
print("="*70)

try:
    df = pd.read_csv(csv_file, nrows=1)
    
    print(f"\nTotal columns: {len(df.columns)}")
    print("\nAll columns:")
    for i, col in enumerate(df.columns, 1):
        print(f"  {i:3d}. {col}")
    
    # Check for similar column names
    print("\n" + "="*70)
    print("MAPPING TO OUR 17 FEATURES")
    print("="*70)
    
    mapping = {
        'Flow Duration': 'flow_duration',
        'Total Fwd Packets': 'tot_fwd_pkts',
        'Total Backward Packets': 'tot_bwd_pkts',
        'Total Length of Fwd Packets': 'totlen_fwd_pkts',
        'Total Length of Bwd Packets': 'totlen_bwd_pkts',
        'Flow Packets/s': 'fwd_pkts_per_s',  # might need calculation
        'Flow Bytes/s': 'fwd_bytes_per_s',
        'Average Packet Size': 'avg_fwd_pkt_size',
        'Fwd IAT Mean': 'fwd_iat_mean',
        'Fwd IAT Std': 'fwd_iat_std',
        'Bwd IAT Mean': 'bwd_iat_mean',
        'Bwd IAT Std': 'bwd_iat_std',
        'SYN Flag Count': 'syn_count',
        'RST Flag Count': 'rst_count',
        'FIN Flag Count': 'fin_count',
    }
    
    print("\nChecking for similar columns:")
    for cicids_col, our_col in mapping.items():
        if cicids_col in df.columns:
            print(f"  ✅ {cicids_col} → {our_col}")
        else:
            # Try case-insensitive match
            found = False
            for col in df.columns:
                if cicids_col.lower() in col.lower():
                    print(f"  ⚠️  {col} → {our_col} (similar)")
                    found = True
                    break
            if not found:
                print(f"  ❌ {cicids_col} → {our_col} (missing)")
    
except Exception as e:
    print(f"\n❌ Error: {e}")
