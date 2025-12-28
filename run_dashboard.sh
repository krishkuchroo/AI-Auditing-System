#!/bin/bash
# Dashboard launcher script
# This ensures we use the correct Python version from venv

# Change to project directory
cd "$(dirname "$0")"

# Activate virtual environment
if [ -d "venv" ]; then
    source venv/bin/activate
else
    echo "ERROR: Virtual environment not found!"
    echo "Please run: python3 -m venv venv && source venv/bin/activate && pip install -r requirements.txt"
    exit 1
fi

# Run dashboard with venv python
python scripts/run_dashboard.py
