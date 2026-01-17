#!/usr/bin/env python3
"""
Path Verification Tool - Checks all critical paths in the project
Run this after moving files to a new location to ensure everything is properly configured
"""

import sys
import os

# Add src to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'src'))

def check_paths():
    """Check all critical paths and configurations."""
    
    print("\n" + "="*70)
    print("NG-FIREWALL PATH VERIFICATION")
    print("="*70 + "\n")
    
    # Get paths
    root = os.path.dirname(os.path.abspath(__file__))
    src = os.path.join(root, 'src')
    tests = os.path.join(root, 'tests')
    data = os.path.join(root, 'data')
    utils = os.path.join(root, 'utils')
    tools = os.path.join(root, 'tools')
    logs = os.path.join(root, 'logs')
    bot = os.path.join(root, 'bot')
    docs = os.path.join(root, 'docs')
    
    paths = {
        'Project Root': root,
        'Source (src/)': src,
        'Tests': tests,
        'Data': data,
        'Utils': utils,
        'Tools': tools,
        'Logs': logs,
        'Bot': bot,
        'Docs': docs,
    }
    
    print("📁 DIRECTORY STRUCTURE:")
    all_ok = True
    for name, path in paths.items():
        exists = "✅" if os.path.exists(path) else "❌"
        print(f"  {exists} {name:25} {path}")
        if not os.path.exists(path):
            all_ok = False
    
    print("\n📄 CRITICAL FILES:")
    critical_files = {
        'run.py': os.path.join(root, 'run.py'),
        'main.py': os.path.join(src, 'main.py'),
        'config.py': os.path.join(src, 'config.py'),
        'ml_engine.py': os.path.join(src, 'ml_engine.py'),
        'gui.py': os.path.join(src, 'gui.py'),
        'requirements.txt': os.path.join(root, 'requirements.txt'),
        'README.md': os.path.join(root, 'README.md'),
    }
    
    for name, path in critical_files.items():
        exists = "✅" if os.path.isfile(path) else "❌"
        print(f"  {exists} {name:25} {path}")
        if not os.path.isfile(path):
            all_ok = False
    
    print("\n🔧 CONFIGURATION CHECK:")
    try:
        from config import PROJECT_DIR, DATA_DIR, MODEL_FILE, DATABASE_FILE
        print(f"  ✅ Config imports successfully")
        print(f"     PROJECT_DIR: {PROJECT_DIR}")
        print(f"     DATA_DIR: {DATA_DIR}")
        print(f"     MODEL_FILE: {MODEL_FILE}")
        print(f"     DATABASE_FILE: {DATABASE_FILE}")
    except ImportError as e:
        print(f"  ❌ Config import failed: {e}")
        all_ok = False
    
    print("\n📦 PYTHON PATH:")
    for i, p in enumerate(sys.path[:5]):
        print(f"  [{i}] {p}")
    
    print("\n" + "="*70)
    if all_ok:
        print("✅ ALL PATHS VERIFIED SUCCESSFULLY!")
        print("\nYou can now run: python run.py")
    else:
        print("⚠️  SOME PATHS ARE MISSING OR INCORRECT")
        print("\nPlease check the directory structure and try again.")
    print("="*70 + "\n")
    
    return all_ok

if __name__ == "__main__":
    success = check_paths()
    sys.exit(0 if success else 1)
