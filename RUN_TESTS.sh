#!/bin/bash
# Simple script to set up and run tests
# Usage: bash RUN_TESTS.sh

echo "======================================"
echo "Power Plant AI Auditing System"
echo "Quick Setup and Test"
echo "======================================"
echo ""

# Navigate to project directory
cd "$(dirname "$0")"

# Check if virtual environment exists
if [ ! -d "venv" ]; then
    echo "Creating virtual environment..."
    python3 -m venv venv
    echo "✓ Virtual environment created"
    echo ""
fi

# Activate virtual environment
echo "Activating virtual environment..."
source venv/bin/activate

# Check if dependencies installed
if ! python -c "import numpy" 2>/dev/null; then
    echo "Installing dependencies..."
    pip install --upgrade pip --quiet
    pip install -r requirements.txt
    echo "✓ Dependencies installed"
    echo ""
else
    echo "✓ Dependencies already installed"
    echo ""
fi

# Run quick test
echo "Running quick test..."
python scripts/quick_test.py

echo ""
echo "======================================"
echo "To run more tests:"
echo "======================================"
echo "  source venv/bin/activate"
echo "  python scripts/test_foundation.py"
echo "  python scripts/test_attacks.py"
echo "  python -m pytest tests/unit/ -v"
echo ""
