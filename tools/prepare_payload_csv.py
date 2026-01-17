"""
Prepare a smaller, balanced payload CSV for training.
Memory-efficient version using index-based sampling.

Usage:
    python prepare_payload_csv.py
    python prepare_payload_csv.py --samples-per-class 5000
"""

import os
import argparse
import pandas as pd
import numpy as np
from collections import defaultdict
import random

def prepare_balanced_csv(
    input_csv: str = "data/Payload_data_CICIDS2017.csv",
    output_csv: str = "data/payload_balanced.csv",
    samples_per_class: int = 5000,
    max_benign: int = 10000,
    seed: int = 42
):
    """
    Create a balanced, smaller CSV - memory efficient version.
    """
    random.seed(seed)
    np.random.seed(seed)
    
    print("=" * 60)
    print("🔧 PREPARING BALANCED PAYLOAD CSV (Memory Efficient)")
    print("=" * 60)
    print(f"Input:  {input_csv}")
    print(f"Output: {output_csv}")
    print(f"Samples per attack class: {samples_per_class}")
    print(f"Max benign samples: {max_benign}")
    print("=" * 60)
    
    if not os.path.exists(input_csv):
        print(f"❌ Input file not found: {input_csv}")
        return False
    
    file_size_gb = os.path.getsize(input_csv) / (1024**3)
    print(f"\n📂 Input file size: {file_size_gb:.2f} GB")
    
    # Pass 1: Count labels and collect row indices per label
    print("\n📊 Pass 1: Counting labels and collecting indices...")
    label_indices = defaultdict(list)
    chunk_size = 50000  # Smaller chunks
    row_offset = 0
    columns = None
    
    for i, chunk in enumerate(pd.read_csv(input_csv, encoding='latin-1', 
                                          chunksize=chunk_size, 
                                          usecols=['label'],  # Only read label column!
                                          low_memory=True)):
        if columns is None:
            # Get full column list from first few rows
            sample = pd.read_csv(input_csv, encoding='latin-1', nrows=5)
            columns = list(sample.columns)
            print(f"   Total columns: {len(columns)}")
        
        for local_idx, label in enumerate(chunk['label'].values):
            label_str = str(label).strip()
            label_indices[label_str].append(row_offset + local_idx)
        
        row_offset += len(chunk)
        if (i + 1) % 10 == 0:
            print(f"   Processed {row_offset:,} rows...")
    
    print(f"\n📋 Total rows: {row_offset:,}")
    print(f"📋 Unique labels: {len(label_indices)}")
    print("\nLabel distribution:")
    for label in sorted(label_indices.keys(), key=lambda x: -len(label_indices[x])):
        print(f"   {label:40s}: {len(label_indices[label]):>10,}")
    
    # Determine samples to take from each class
    selected_indices = []
    print("\n🎯 Selecting balanced samples...")
    
    for label, indices in label_indices.items():
        if label.upper() == 'BENIGN':
            n_samples = min(len(indices), max_benign)
        else:
            n_samples = min(len(indices), samples_per_class)
        
        # Random sample indices
        if len(indices) > n_samples:
            sampled = random.sample(indices, n_samples)
        else:
            sampled = indices
        
        selected_indices.extend(sampled)
        print(f"   {label:40s}: {len(sampled):>6,} samples")
    
    # Sort indices for efficient reading
    selected_indices = sorted(selected_indices)
    total_samples = len(selected_indices)
    print(f"\n📊 Total selected: {total_samples:,} samples")
    
    # Pass 2: Read only selected rows
    print("\n📊 Pass 2: Extracting selected rows...")
    
    # Convert to set for O(1) lookup
    selected_set = set(selected_indices)
    
    # Read in chunks and collect matching rows
    collected_rows = []
    row_offset = 0
    
    for i, chunk in enumerate(pd.read_csv(input_csv, encoding='latin-1', 
                                          chunksize=chunk_size,
                                          low_memory=True)):
        # Find which rows in this chunk we need
        chunk_end = row_offset + len(chunk)
        needed_in_chunk = [idx - row_offset for idx in selected_indices 
                          if row_offset <= idx < chunk_end]
        
        if needed_in_chunk:
            # Extract needed rows using iloc (fast)
            selected_chunk = chunk.iloc[needed_in_chunk].copy()
            collected_rows.append(selected_chunk)
        
        row_offset = chunk_end
        
        if (i + 1) % 10 == 0:
            collected_count = sum(len(df) for df in collected_rows)
            print(f"   Processed {row_offset:,} rows, collected {collected_count:,}...")
        
        # Early exit if we've passed all selected indices
        if row_offset > max(selected_indices):
            break
    
    # Combine all collected rows
    print("\n💾 Combining data...")
    df = pd.concat(collected_rows, ignore_index=True)
    
    # Shuffle
    df = df.sample(frac=1, random_state=seed).reset_index(drop=True)
    
    # Fix label encoding issues
    df['label'] = df['label'].str.replace('â\x80\x93', '-', regex=False)
    df['label'] = df['label'].str.strip()
    
    print(f"\n📋 Final dataset: {len(df):,} rows x {len(df.columns):,} columns")
    print("\nFinal label distribution:")
    for label, count in df['label'].value_counts().items():
        print(f"   {label:40s}: {count:>8,}")
    
    # Save
    print(f"\n💾 Saving to {output_csv}...")
    df.to_csv(output_csv, index=False)
    
    output_size_mb = os.path.getsize(output_csv) / (1024**2)
    print(f"✅ Saved! Size: {output_size_mb:.1f} MB")
    
    print("\n" + "=" * 60)
    print("✅ DONE!")
    print("=" * 60)
    print(f"\nTo train with this CSV:")
    print(f"   python train_payload_model.py --csv {output_csv}")
    
    return True


def main():
    parser = argparse.ArgumentParser(description='Prepare balanced payload CSV')
    parser.add_argument('--input', type=str, 
                       default='data/Payload_data_CICIDS2017.csv',
                       help='Input large CSV path')
    parser.add_argument('--output', type=str,
                       default='data/payload_balanced.csv',
                       help='Output balanced CSV path')
    parser.add_argument('--samples-per-class', type=int, default=5000,
                       help='Max samples per attack class (default: 5000)')
    parser.add_argument('--max-benign', type=int, default=10000,
                       help='Max benign samples (default: 10000)')
    parser.add_argument('--seed', type=int, default=42,
                       help='Random seed')
    
    args = parser.parse_args()
    
    prepare_balanced_csv(
        input_csv=args.input,
        output_csv=args.output,
        samples_per_class=args.samples_per_class,
        max_benign=args.max_benign,
        seed=args.seed
    )


if __name__ == '__main__':
    main()
