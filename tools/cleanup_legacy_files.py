"""
Cleanup script to remove legacy database and log files from project root
"""

import os
from pathlib import Path

PROJECT_ROOT = Path(__file__).parent

# Legacy files that should be in data/ directory
LEGACY_FILES = [
    "firewall_attack_log.db",
    "firewall_attack_log.db-journal",
    "detection_debug.log",
    "firewall_rollback.json",
]

def cleanup_legacy_files():
    """Remove legacy files from project root."""
    print("="*80)
    print("🧹 CLEANING UP LEGACY FILES")
    print("="*80)
    
    removed = 0
    not_found = 0
    
    for filename in LEGACY_FILES:
        filepath = PROJECT_ROOT / filename
        
        if filepath.exists():
            try:
                filepath.unlink()
                print(f"✅ Removed: {filename}")
                removed += 1
            except Exception as e:
                print(f"❌ Error removing {filename}: {e}")
        else:
            print(f"⏭️  Not found: {filename}")
            not_found += 1
    
    print("\n" + "="*80)
    print(f"📊 Summary: {removed} removed, {not_found} not found")
    print("="*80)
    
    if removed > 0:
        print("\n✅ Cleanup complete! All data now in /data directory")
    else:
        print("\nℹ️  No legacy files found - already clean!")

if __name__ == "__main__":
    cleanup_legacy_files()
