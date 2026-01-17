"""
Prepare CICIDS2017 data for training by renaming columns and computing missing features
"""
import pandas as pd
import numpy as np
import os
import glob

# Column mapping from CICIDS2017 to our feature names (after stripping spaces)
COLUMN_MAPPING = {
    'Flow Duration': 'flow_duration',
    'Total Fwd Packets': 'tot_fwd_pkts',
    'Total Backward Packets': 'tot_bwd_pkts',
    'Total Length of Fwd Packets': 'totlen_fwd_pkts',
    'Total Length of Bwd Packets': 'totlen_bwd_pkts',
    'Flow Packets/s': 'flow_pkts_per_s',
    'Flow Bytes/s': 'flow_bytes_per_s',
    'Fwd Packets/s': 'fwd_pkts_per_s',
    'Bwd Packets/s': 'bwd_pkts_per_s',
    'Average Packet Size': 'avg_pkt_size',
    'Avg Fwd Segment Size': 'avg_fwd_pkt_size',
    'Avg Bwd Segment Size': 'avg_bwd_pkt_size',
    'Fwd IAT Mean': 'fwd_iat_mean',
    'Fwd IAT Std': 'fwd_iat_std',
    'Bwd IAT Mean': 'bwd_iat_mean',
    'Bwd IAT Std': 'bwd_iat_std',
    'SYN Flag Count': 'syn_count',
    'RST Flag Count': 'rst_count',
    'FIN Flag Count': 'fin_count',
    'Label': 'label',
}

def prepare_dataset(input_csv, output_csv):
    """Prepare a single CSV file."""
    print(f"\nProcessing: {input_csv}")
    
    try:
        # Read CSV
        df = pd.read_csv(input_csv)
        print(f"  Loaded {len(df)} rows, {len(df.columns)} columns")
        
        # Strip whitespace from column names first
        df.columns = df.columns.str.strip()
        
        # Rename columns
        df = df.rename(columns=COLUMN_MAPPING)
        
        # Compute missing features if needed
        if 'fwd_pkts_per_s' not in df.columns and 'flow_pkts_per_s' in df.columns:
            # Estimate fwd/bwd packets per second from total
            if 'tot_fwd_pkts' in df.columns and 'tot_bwd_pkts' in df.columns:
                total_pkts = df['tot_fwd_pkts'] + df['tot_bwd_pkts']
                total_pkts = total_pkts.replace(0, 1)  # Avoid division by zero
                df['fwd_pkts_per_s'] = df['flow_pkts_per_s'] * (df['tot_fwd_pkts'] / total_pkts)
                df['bwd_pkts_per_s'] = df['flow_pkts_per_s'] * (df['tot_bwd_pkts'] / total_pkts)
        
        if 'avg_fwd_pkt_size' not in df.columns:
            # Compute from total length and packet count
            if 'totlen_fwd_pkts' in df.columns and 'tot_fwd_pkts' in df.columns:
                df['avg_fwd_pkt_size'] = df['totlen_fwd_pkts'] / df['tot_fwd_pkts'].replace(0, 1)
        
        if 'avg_bwd_pkt_size' not in df.columns:
            if 'totlen_bwd_pkts' in df.columns and 'tot_bwd_pkts' in df.columns:
                df['avg_bwd_pkt_size'] = df['totlen_bwd_pkts'] / df['tot_bwd_pkts'].replace(0, 1)
        
        # Compute synack_count (not in CICIDS, estimate as 0 or from ACK flag)
        if 'synack_count' not in df.columns:
            if 'ACK Flag Count' in df.columns and 'syn_count' in df.columns:
                # Rough estimate: SYN-ACK is when both SYN and ACK are set
                # Since we don't have exact info, use a fraction of ACK flags
                df['synack_count'] = (df['syn_count'] * 0.5).fillna(0).astype(int)
            else:
                df['synack_count'] = 0
        
        # Select only the 17 features + label
        required_features = [
            'flow_duration', 'tot_fwd_pkts', 'tot_bwd_pkts', 'totlen_fwd_pkts', 'totlen_bwd_pkts',
            'fwd_pkts_per_s', 'bwd_pkts_per_s', 'avg_fwd_pkt_size', 'avg_bwd_pkt_size',
            'fwd_iat_mean', 'fwd_iat_std', 'bwd_iat_mean', 'bwd_iat_std',
            'syn_count', 'synack_count', 'rst_count', 'fin_count', 'label'
        ]
        
        # Check which features are present
        missing = [f for f in required_features if f not in df.columns]
        if missing:
            print(f"  ⚠️  Missing features: {missing}")
            # Fill missing with 0
            for feat in missing:
                if feat != 'label':
                    df[feat] = 0
        
        # Select only required columns
        df = df[required_features]
        
        # Clean data
        df = df.replace([np.inf, -np.inf], 0)
        df = df.fillna(0)
        
        # Save
        df.to_csv(output_csv, index=False)
        print(f"  ✅ Saved to: {output_csv}")
        print(f"  Features: {len(required_features)-1}, Rows: {len(df)}")
        
        # Show label distribution
        if 'label' in df.columns:
            print(f"  Label distribution:")
            for label, count in df['label'].value_counts().head(5).items():
                print(f"    - {label}: {count}")
        
        return True
        
    except Exception as e:
        print(f"  ❌ Error: {e}")
        return False

def main():
    print("="*70)
    print("CICIDS2017 DATA PREPARATION")
    print("="*70)
    
    # Process all CICIDS CSV files
    cicids_files = glob.glob('MachineLearningCVE/*.csv')
    
    if not cicids_files:
        print("\n❌ No CSV files found in MachineLearningCVE/")
        return
    
    print(f"\nFound {len(cicids_files)} CSV files")
    
    # Process each file
    processed = []
    for csv_file in cicids_files:
        basename = os.path.basename(csv_file)
        output_file = f"prepared_{basename}"
        
        if prepare_dataset(csv_file, output_file):
            processed.append(output_file)
    
    # Combine all processed files
    if processed:
        print("\n" + "="*70)
        print("COMBINING ALL FILES")
        print("="*70)
        
        dfs = []
        for f in processed:
            try:
                df = pd.read_csv(f)
                dfs.append(df)
                print(f"  ✅ Loaded {f}: {len(df)} rows")
            except Exception as e:
                print(f"  ❌ Error loading {f}: {e}")
        
        if dfs:
            combined = pd.concat(dfs, ignore_index=True)
            combined.to_csv('cicids2017_prepared.csv', index=False)
            
            print(f"\n✅ COMBINED DATASET SAVED: cicids2017_prepared.csv")
            print(f"   Total rows: {len(combined)}")
            print(f"   Features: 17")
            print(f"\n   Label distribution:")
            for label, count in combined['label'].value_counts().head(10).items():
                print(f"     - {label}: {count}")
            
            print("\n" + "="*70)
            print("READY TO TRAIN!")
            print("="*70)
            print("\nRun training with:")
            print("  python train.py --csv cicids2017_prepared.csv --out firewall_model_pretrained.pkl")
    
if __name__ == '__main__':
    main()
