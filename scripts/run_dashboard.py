#!/usr/bin/env python3
"""
Launch the Power Plant AI Auditing System Dashboard.

This script provides a simple way to start the interactive dashboard
for demonstrating the system's capabilities.

Usage:
    python scripts/run_dashboard.py

Access the dashboard at: http://localhost:8050
"""

import sys
from pathlib import Path

# Add project root to path
project_root = Path(__file__).parent.parent
sys.path.insert(0, str(project_root))

def main():
    """Main entry point"""
    print("\n" + "="*70)
    print("LAUNCHING POWER PLANT AI AUDITING SYSTEM DASHBOARD")
    print("="*70)
    print("\nInitializing components...")

    try:
        # Import and run the dashboard app
        from src.dashboard.app import app
        import os

        # Configuration
        port = int(os.environ.get('DASHBOARD_PORT', 8050))
        debug = os.environ.get('DEBUG', 'True').lower() == 'true'

        print("\nDashboard initialized")
        print("Port: " + str(port))
        print("Debug mode: " + str(debug))
        print("\nAccess dashboard at: http://localhost:" + str(port))
        print("\nFeatures:")
        print("  - Attack scenario demonstrations (5 attack types)")
        print("  - Multi-detector ensemble results (SPC, Anomaly, Physics)")
        print("  - Cryptographic audit trail viewer")
        print("  - Real-time HMAC chain verification")
        print("\nSystem ready for demonstration")
        print("="*70 + "\n")

        # Run the server
        app.run(
            debug=debug,
            host='0.0.0.0',
            port=port
        )

    except KeyboardInterrupt:
        print("\n\nDashboard shutdown requested")
        print("Goodbye!\n")
        sys.exit(0)

    except ImportError as e:
        print("\nERROR: Missing dependencies")
        print("   " + str(e))
        print("\nPlease install requirements:")
        print("   pip install -r requirements.txt")
        sys.exit(1)

    except Exception as e:
        print("\nERROR: Failed to start dashboard")
        print("   " + str(e))
        import traceback
        traceback.print_exc()
        sys.exit(1)

if __name__ == '__main__':
    main()
