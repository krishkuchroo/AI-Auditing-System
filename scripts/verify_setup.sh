#!/bin/bash
# Verification script for Power Plant AI Auditing System setup

set -e

echo "========================================"
echo "Power Plant AI Auditing System"
echo "Setup Verification Script"
echo "========================================"
echo ""

# Colors for output
GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

# Check Python version
echo "Checking Python version..."
PYTHON_VERSION=$(python3 --version 2>&1 | awk '{print $2}')
REQUIRED_VERSION="3.11"

if [[ $(echo -e "$PYTHON_VERSION\n$REQUIRED_VERSION" | sort -V | head -n1) == "$REQUIRED_VERSION" ]]; then
    echo -e "${GREEN}✓${NC} Python $PYTHON_VERSION detected"
else
    echo -e "${RED}✗${NC} Python 3.11+ required. Found: $PYTHON_VERSION"
    exit 1
fi
echo ""

# Check if virtual environment is active
echo "Checking virtual environment..."
if [[ "$VIRTUAL_ENV" != "" ]]; then
    echo -e "${GREEN}✓${NC} Virtual environment active: $VIRTUAL_ENV"
else
    echo -e "${YELLOW}⚠${NC} No virtual environment detected"
    echo "  Recommendation: python3 -m venv venv && source venv/bin/activate"
fi
echo ""

# Check if dependencies are installed
echo "Checking dependencies..."
MISSING_DEPS=0

check_package() {
    if python3 -c "import $1" 2>/dev/null; then
        echo -e "${GREEN}✓${NC} $1"
    else
        echo -e "${RED}✗${NC} $1 (missing)"
        MISSING_DEPS=1
    fi
}

check_package "numpy"
check_package "pandas"
check_package "sklearn"
check_package "structlog"
check_package "pydantic"
check_package "cryptography"

if [ $MISSING_DEPS -eq 1 ]; then
    echo ""
    echo -e "${YELLOW}⚠${NC} Some dependencies are missing"
    echo "  Install with: pip install -r requirements.txt"
    echo ""
fi
echo ""

# Check directory structure
echo "Checking directory structure..."
check_dir() {
    if [ -d "$1" ]; then
        echo -e "${GREEN}✓${NC} $1"
    else
        echo -e "${RED}✗${NC} $1 (missing)"
    fi
}

check_dir "src/config"
check_dir "src/data"
check_dir "src/detection"
check_dir "src/ml"
check_dir "src/audit"
check_dir "src/database"
check_dir "src/dashboard"
check_dir "tests"
check_dir "docker"
check_dir "scripts"
check_dir "docs"
echo ""

# Check key files
echo "Checking key files..."
check_file() {
    if [ -f "$1" ]; then
        echo -e "${GREEN}✓${NC} $1"
    else
        echo -e "${RED}✗${NC} $1 (missing)"
    fi
}

check_file "requirements.txt"
check_file "pyproject.toml"
check_file ".gitignore"
check_file ".env.example"
check_file "README.md"
check_file "src/config/settings.py"
check_file "src/config/logging_config.py"
check_file "src/data/generator.py"
echo ""

# Check for .env file
echo "Checking environment configuration..."
if [ -f ".env" ]; then
    echo -e "${GREEN}✓${NC} .env file exists"
else
    echo -e "${YELLOW}⚠${NC} .env file not found"
    echo "  Create from template: cp .env.example .env"
fi
echo ""

# Check Docker
echo "Checking Docker installation..."
if command -v docker &> /dev/null; then
    DOCKER_VERSION=$(docker --version | awk '{print $3}')
    echo -e "${GREEN}✓${NC} Docker installed: $DOCKER_VERSION"

    if docker info &> /dev/null; then
        echo -e "${GREEN}✓${NC} Docker daemon is running"
    else
        echo -e "${YELLOW}⚠${NC} Docker daemon is not running"
        echo "  Start Docker Desktop or run: sudo systemctl start docker"
    fi
else
    echo -e "${YELLOW}⚠${NC} Docker not found (optional for local development)"
fi
echo ""

# Try to import configuration
echo "Testing configuration loading..."
if python3 -c "from src.config.settings import get_settings; get_settings()" 2>/dev/null; then
    echo -e "${GREEN}✓${NC} Configuration loads successfully"
else
    echo -e "${RED}✗${NC} Configuration failed to load"
    echo "  Check src/config/settings.py and .env file"
fi
echo ""

# Try to generate sample data
echo "Testing data generation..."
TEST_SCRIPT="
from src.data.generator import SensorDataGenerator
try:
    gen = SensorDataGenerator(random_seed=42)
    df = gen.generate(days=1, sampling_interval_seconds=300)
    print(f'Generated {len(df)} samples')
    exit(0)
except Exception as e:
    print(f'Error: {e}')
    exit(1)
"

if python3 -c "$TEST_SCRIPT" &> /dev/null; then
    echo -e "${GREEN}✓${NC} Data generation works"
else
    echo -e "${RED}✗${NC} Data generation failed"
    echo "  Check src/data/generator.py"
fi
echo ""

# Summary
echo "========================================"
echo "Summary"
echo "========================================"

if [ $MISSING_DEPS -eq 0 ]; then
    echo -e "${GREEN}✓${NC} All checks passed!"
    echo ""
    echo "Next steps:"
    echo "1. Run foundation test: python scripts/test_foundation.py"
    echo "2. Start development: Continue with attack scenario implementation"
    echo "3. Or start Docker: docker-compose -f docker/docker-compose.yml up"
else
    echo -e "${YELLOW}⚠${NC} Some checks failed"
    echo ""
    echo "Fix issues above, then run this script again"
fi
echo ""
