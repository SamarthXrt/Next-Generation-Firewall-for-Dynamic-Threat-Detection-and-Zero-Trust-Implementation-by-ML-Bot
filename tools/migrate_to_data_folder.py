"""
Migration Script: Move data files to /data directory
Run this once to organize your project structure
"""

import os
import shutil
from pathlib import Path

# Files to move to data directory
FILES_TO_MOVE = [
    # Models
    "firewall_model_pretrained.pkl",
    
    # Databases
    "firewall_attack_log.db",
    
    # Training datasets
    "cicids2017_prepared.csv",
    "balanced_traffic.csv",
    "training_balanced.csv",
    "unknown_focus.csv",
    "attack_heavy.csv",
    "benign_heavy.csv",
    
    # Prepared datasets
    "prepared_Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv",
    "prepared_Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv",
    "prepared_Friday-WorkingHours-Morning.pcap_ISCX.csv",
    "prepared_Monday-WorkingHours.pcap_ISCX.csv",
    "prepared_Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv",
    "prepared_Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv",
    "prepared_Tuesday-WorkingHours.pcap_ISCX.csv",
    "prepared_Wednesday-workingHours.pcap_ISCX.csv",
    
    # Test data
    "validation_results.csv",
    "attack_traffic.py",
    
    # Logs
    "firewall_rollback.json",
    "detection_debug.log",
]

def migrate_files():
    """Move files from project root to data directory."""
    project_dir = Path(__file__).parent
    data_dir = project_dir / "data"
    
    # Create data directory if it doesn't exist
    data_dir.mkdir(exist_ok=True)
    
    print("="*80)
    print("📦 MIGRATING FILES TO /data DIRECTORY")
    print("="*80)
    
    moved = 0
    skipped = 0
    errors = 0
    
    for filename in FILES_TO_MOVE:
        source = project_dir / filename
        destination = data_dir / filename
        
        # Skip if source doesn't exist
        if not source.exists():
            print(f"⏭️  Skipped (not found): {filename}")
            skipped += 1
            continue
        
        # Skip if already in data directory
        if destination.exists():
            print(f"⏭️  Skipped (already exists): {filename}")
            skipped += 1
            continue
        
        # Move file
        try:
            shutil.move(str(source), str(destination))
            print(f"✅ Moved: {filename}")
            moved += 1
        except Exception as e:
            print(f"❌ Error moving {filename}: {e}")
            errors += 1
    
    print("\n" + "="*80)
    print("📊 MIGRATION SUMMARY")
    print("="*80)
    print(f"✅ Moved: {moved} files")
    print(f"⏭️  Skipped: {skipped} files")
    print(f"❌ Errors: {errors} files")
    
    if moved > 0:
        print("\n✅ Migration complete!")
        print("   All data files are now in the /data directory")
        print("   The application will automatically use the new paths")
    elif skipped > 0 and moved == 0:
        print("\nℹ️  All files already in /data directory or not found")
    
    print("\n" + "="*80)

if __name__ == "__main__":
    migrate_files()
