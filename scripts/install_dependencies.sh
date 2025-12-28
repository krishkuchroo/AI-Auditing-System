#!/bin/bash
# Install dependencies for the Power Plant AI Auditing System

echo "======================================"
echo "Installing Dependencies"
echo "======================================"
echo ""

# Check Python 3 version
PYTHON_VERSION=$(python3 --version 2>&1)
echo "Using: $PYTHON_VERSION"
echo ""

# Check if virtual environment is active
if [[ "$VIRTUAL_ENV" != "" ]]; then
    echo "✓ Virtual environment active: $VIRTUAL_ENV"
else
    echo "⚠ Warning: No virtual environment active"
    echo "  Recommendation: python3 -m venv venv && source venv/bin/activate"
    echo ""
    read -p "Continue without virtual environment? (y/N) " -n 1 -r
    echo
    if [[ ! $REPLY =~ ^[Yy]$ ]]; then
        exit 1
    fi
fi

echo ""
echo "Installing Python packages..."
python3 -m pip install --upgrade pip
python3 -m pip install -r requirements.txt

echo ""
echo "======================================"
echo "Installation Complete!"
echo "======================================"
echo ""
echo "Test the installation:"
echo "  python3 scripts/test_foundation.py"
echo "  python3 scripts/test_attacks.py"
echo ""
