# AI Auditing System for Power Plants

A comprehensive security system for detecting attacks on AI-powered industrial control systems. Demonstrates five attack types and multi-layered detection with cryptographic audit logging.

## Quick Start

### Prerequisites

- Python 3.10 or higher
- pip (Python package installer)

### Installation

1. **Clone or download this repository**

2. **Create a virtual environment**
```bash
python3 -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate
```

3. **Install dependencies**
```bash
pip install -r requirements.txt
```

### Running the System

**Launch the dashboard:**
```bash
python scripts/run_dashboard.py
```

**Or use the shell script:**
```bash
./run_dashboard.sh
```

**Access the dashboard:**
Open your browser to http://localhost:8050

## Usage

1. **Select an attack type** from the dropdown (False Data Injection, Training Poison, etc.)
2. **Choose severity level** (Low, Medium, High)
3. **Click "Execute Attack"** to simulate the attack
4. **View detection results** from three independent detectors
5. **Verify audit trail** to see cryptographic logging in action

## Attack Types

- **False Data Injection** - Manipulates sensor readings to trigger incorrect AI decisions
- **Training Data Poisoning** - Corrupts historical data used for model training
- **Supply Chain Backdoor** - Simulates compromised components introducing malicious behavior
- **Model Drift Exploitation** - Exploits gradual performance degradation
- **Insider Threat** - Simulates unauthorized modifications by privileged users

## Detection System

Three independent detection layers:

1. **Statistical Process Control (SPC)** - PCA-based anomaly detection with control charts
2. **Anomaly Detection Ensemble** - Combines Isolation Forest and Local Outlier Factor
3. **Physics-Based Validation** - Validates thermodynamic constraints

**Overall detection:** Majority vote (2 out of 3 detectors must agree)

## Testing

**Run all attack tests:**
```bash
python scripts/test_all_attacks.py
```

**Run unit tests:**
```bash
python -m pytest tests/unit/ -v
```

## Project Structure

```
AI-Auditig-Systems/
├── src/
│   ├── config/          # Configuration management
│   ├── data/            # Data generation and attack simulation
│   ├── detection/       # Three detection systems
│   ├── audit/           # Cryptographic audit logging
│   ├── ml/              # ML model management
│   └── dashboard/       # Web dashboard
├── scripts/             # Executable scripts
├── tests/               # Unit and integration tests
├── requirements.txt     # Python dependencies
└── README.md           # This file
```

## Key Features

- **100% detection rate** across all attack types (batch analysis mode)
- **Cryptographic audit trail** with HMAC-SHA256 signatures and hash chaining
- **Real-time dashboard** for attack demonstration and monitoring
- **Multi-layered defense** with three independent detection systems
- **Synthetic data generation** - no real power plant data required

## Requirements

See [requirements.txt](requirements.txt) for complete list. Key dependencies:

- **dash** - Web dashboard framework
- **plotly** - Interactive visualizations
- **pandas** - Data manipulation
- **numpy** - Numerical computing
- **scikit-learn** - Machine learning algorithms
- **pycryptodome** - Cryptographic operations

## Troubleshooting

**Python 2 error (`ImportError: No module named pathlib`)**
- Make sure you're using Python 3: `python3 --version`
- Activate the virtual environment: `source venv/bin/activate`

**Port 8050 already in use**
- Use a different port: `DASHBOARD_PORT=8051 python scripts/run_dashboard.py`

**Missing dependencies**
- Reinstall: `pip install -r requirements.txt`

## Documentation

- [PROJECT_SUMMARY.md](PROJECT_SUMMARY.md) - Detailed technical overview

## License

This project is for educational and research purposes.
