#!/usr/bin/env python3
"""
NG-FIREWALL Launcher
Main entry point for the Firewall ML IDS application
"""

import sys
import os

# Add src directory to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'src'))

if __name__ == "__main__":
    # Import after path is set
    from main import launch_main_application
    
    # Show Bot Launcher first
    try:
        from bot.launcher import show_launcher
        show_launcher(on_activate_callback=launch_main_application)
    except ImportError:
        # Fallback: launch directly if launcher not available
        print("Bot launcher not available, starting directly...")
        launch_main_application()
