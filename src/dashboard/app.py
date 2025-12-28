"""
Main dashboard application for Power Plant AI Auditing System.

Features:
- Real-time attack detection visualization
- Multi-detector ensemble results
- Cryptographic audit trail viewer
- System performance metrics
"""

import dash
from dash import html, dcc, Input, Output, State, callback_context
import dash_bootstrap_components as dbc
import plotly.graph_objects as go
import plotly.express as px
import pandas as pd
from datetime import datetime, timedelta, timezone
import json
from typing import Dict, Any, List
import os

# Import project modules
from src.config.settings import get_settings
from src.data.generator import SensorDataGenerator
from src.data.attack_simulator import AttackManager
from src.detection import (
    StatisticalProcessControl,
    AnomalyDetectionEnsemble,
    PhysicsBasedValidation
)
from src.audit.logger import CryptographicAuditLogger

# Settings
settings = get_settings()

# Initialize Dash app with Bootstrap theme
app = dash.Dash(
    __name__,
    external_stylesheets=[dbc.themes.CYBORG],  # Dark theme for security aesthetic
    meta_tags=[
        {"name": "viewport", "content": "width=device-width, initial-scale=1"}
    ],
    suppress_callback_exceptions=True
)

app.title = "Power Plant AI Auditing System"

# Color scheme
COLORS = {
    'background': '#060606',
    'card': '#1a1a1a',
    'primary': '#00d4ff',
    'success': '#00ff41',
    'warning': '#ffd700',
    'danger': '#ff1744',
    'text': '#ffffff',
    'muted': '#888888'
}

# Attack type display names
ATTACK_NAMES = {
    'false_injection': 'False Data Injection',
    'training_poison': 'Training Data Poisoning',
    'supply_chain': 'Supply Chain Backdoor',
    'drift': 'Model Drift Exploitation',
    'insider': 'Insider Threat'
}

# Detector names
DETECTOR_NAMES = {
    'spc': 'Statistical Process Control',
    'ensemble': 'Anomaly Detection Ensemble',
    'physics': 'Physics-Based Validation'
}

# Initialize audit logger
audit_logger = CryptographicAuditLogger()

#############################################################################
# LAYOUT COMPONENTS
#############################################################################

def create_header():
    """Create dashboard header"""
    return dbc.Navbar(
        dbc.Container([
            dbc.Row([
                dbc.Col([
                    html.Div([
                        html.H2("Power Plant AI Auditing System",
                               className="mb-0",
                               style={'color': COLORS['primary']}),
                        html.P("Real-time ML Model Integrity Monitoring",
                              className="mb-0 text-muted small")
                    ])
                ], width=8),
                dbc.Col([
                    html.Div([
                        html.Span("SYSTEM ACTIVE",
                                 style={'color': COLORS['success'], 'fontSize': '14px'}),
                        html.Br(),
                        html.Span(id='current-time', className="text-muted small")
                    ], className="text-end")
                ], width=4)
            ], align="center", className="w-100")
        ], fluid=True),
        color=COLORS['card'],
        dark=True,
        className="mb-4"
    )

def create_stats_cards():
    """Create summary statistics cards"""
    return dbc.Row([
        dbc.Col([
            dbc.Card([
                dbc.CardBody([
                    html.H6("Attack Detection Rate", className="text-muted mb-3"),
                    html.H2(id='detection-rate', children="100%",
                           style={'color': COLORS['success'], 'fontWeight': 'bold'}),
                    html.P("Across all attack types", className="mb-0 small text-muted")
                ], style={'padding': '1.5rem'})
            ], color=COLORS['card'], className="text-center shadow-sm", style={'border': '1px solid #2a2a2a'})
        ], width=3),
        dbc.Col([
            dbc.Card([
                dbc.CardBody([
                    html.H6("Active Detectors", className="text-muted mb-3"),
                    html.H2(id='active-detectors', children="3/3",
                           style={'color': COLORS['primary'], 'fontWeight': 'bold'}),
                    html.P("SPC, Ensemble, Physics", className="mb-0 small text-muted")
                ], style={'padding': '1.5rem'})
            ], color=COLORS['card'], className="text-center shadow-sm", style={'border': '1px solid #2a2a2a'})
        ], width=3),
        dbc.Col([
            dbc.Card([
                dbc.CardBody([
                    html.H6("Audit Logs", className="text-muted mb-3"),
                    html.H2(id='audit-count', children="--",
                           style={'color': COLORS['warning'], 'fontWeight': 'bold'}),
                    html.P("Verified HMAC chain", className="mb-0 small text-muted")
                ], style={'padding': '1.5rem'})
            ], color=COLORS['card'], className="text-center shadow-sm", style={'border': '1px solid #2a2a2a'})
        ], width=3),
        dbc.Col([
            dbc.Card([
                dbc.CardBody([
                    html.H6("System Status", className="text-muted mb-3"),
                    html.H2(id='system-status', children="SECURE",
                           style={'color': COLORS['success'], 'fontWeight': 'bold'}),
                    html.P(id='status-detail', children="No tampering detected",
                          className="mb-0 small text-muted")
                ], style={'padding': '1.5rem'})
            ], color=COLORS['card'], className="text-center shadow-sm", style={'border': '1px solid #2a2a2a'})
        ], width=3)
    ], className="mb-4")

def create_attack_demo_section():
    """Create attack demonstration section"""
    return dbc.Card([
        dbc.CardHeader([
            html.H4("Attack Scenario Demonstration", className="mb-0", style={'fontWeight': '600'})
        ], style={'backgroundColor': COLORS['card'], 'padding': '1rem'}),
        dbc.CardBody([
            dbc.Row([
                dbc.Col([
                    html.Label("Select Attack Type", className="fw-bold mb-2", style={'fontSize': '0.9rem'}),
                    dcc.Dropdown(
                        id='attack-selector',
                        options=[
                            {'label': name, 'value': attack_type}
                            for attack_type, name in ATTACK_NAMES.items()
                        ],
                        value='false_injection',
                        clearable=False,
                        style={'color': '#000000'}
                    )
                ], width=4),
                dbc.Col([
                    html.Label("Severity Level", className="fw-bold mb-2", style={'fontSize': '0.9rem'}),
                    dcc.Dropdown(
                        id='severity-selector',
                        options=[
                            {'label': 'Low (subtle)', 'value': 'low'},
                            {'label': 'Medium (moderate)', 'value': 'medium'},
                            {'label': 'High (severe)', 'value': 'high'}
                        ],
                        value='medium',
                        clearable=False,
                        style={'color': '#000000'}
                    )
                ], width=4),
                dbc.Col([
                    html.Label(" ", className="mb-2", style={'fontSize': '0.9rem'}),
                    dbc.Button(
                        "Execute Attack",
                        id='execute-attack-btn',
                        color="danger",
                        className="w-100",
                        n_clicks=0,
                        style={'fontWeight': '600'}
                    )
                ], width=4)
            ], className="mb-3"),
            html.Hr(style={'borderColor': '#2a2a2a'}),
            dbc.Row([
                dbc.Col([
                    html.Div(id='attack-status', className="mb-3")
                ])
            ]),
            dbc.Row([
                dbc.Col([
                    dcc.Loading(
                        id='attack-visualization-loading',
                        type='default',
                        children=html.Div(id='attack-visualization')
                    )
                ])
            ])
        ], style={'padding': '1.5rem'})
    ], color=COLORS['card'], className="mb-4 shadow-sm", style={'border': '1px solid #2a2a2a'})

def create_detection_results_section():
    """Create detection results visualization"""
    return dbc.Card([
        dbc.CardHeader([
            html.H4("Detection Results", className="mb-0", style={'fontWeight': '600'})
        ], style={'backgroundColor': COLORS['card'], 'padding': '1rem'}),
        dbc.CardBody([
            html.Div(id='detection-results-content')
        ], style={'padding': '1.5rem'})
    ], color=COLORS['card'], className="mb-4 shadow-sm", style={'border': '1px solid #2a2a2a'})

def create_audit_trail_section():
    """Create audit trail viewer"""
    return dbc.Card([
        dbc.CardHeader([
            html.H4("Cryptographic Audit Trail", className="mb-0", style={'fontWeight': '600'})
        ], style={'backgroundColor': COLORS['card'], 'padding': '1rem'}),
        dbc.CardBody([
            dbc.Row([
                dbc.Col([
                    dbc.Button(
                        "Verify Chain Integrity",
                        id='verify-chain-btn',
                        color="primary",
                        className="mb-3",
                        n_clicks=0,
                        style={'fontWeight': '600'}
                    )
                ], width=4),
                dbc.Col([
                    html.Div(id='chain-verification-result')
                ], width=8)
            ]),
            html.Hr(style={'borderColor': '#2a2a2a'}),
            html.Div(id='audit-log-entries')
        ], style={'padding': '1.5rem'})
    ], color=COLORS['card'], className="mb-4 shadow-sm", style={'border': '1px solid #2a2a2a'})

#############################################################################
# MAIN LAYOUT
#############################################################################

app.layout = html.Div([
    # Store components for data persistence
    dcc.Store(id='attack-result-store'),
    dcc.Store(id='detection-results-store'),
    dcc.Store(id='clean-data-store'),
    dcc.Store(id='baseline-established', data=False),

    # Interval for auto-refresh
    dcc.Interval(
        id='interval-component',
        interval=5*1000,  # 5 seconds
        n_intervals=0
    ),

    # Header
    create_header(),

    # Main content
    dbc.Container([
        # Stats cards
        create_stats_cards(),

        # Attack demonstration
        create_attack_demo_section(),

        # Detection results
        create_detection_results_section(),

        # Audit trail
        create_audit_trail_section()
    ], fluid=True)
], style={'backgroundColor': COLORS['background'], 'minHeight': '100vh'})

#############################################################################
# CALLBACKS
#############################################################################

@app.callback(
    Output('current-time', 'children'),
    Input('interval-component', 'n_intervals')
)
def update_time(n):
    """Update current time display"""
    return datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')

@app.callback(
    Output('audit-count', 'children'),
    Input('interval-component', 'n_intervals')
)
def update_audit_count(n):
    """Update audit log count"""
    try:
        entries = audit_logger.load_entries()
        return str(len(entries))
    except:
        return "--"

@app.callback(
    [Output('attack-status', 'children'),
     Output('attack-result-store', 'data'),
     Output('attack-visualization', 'children'),
     Output('detection-results-store', 'data'),
     Output('clean-data-store', 'data')],
    Input('execute-attack-btn', 'n_clicks'),
    [State('attack-selector', 'value'),
     State('severity-selector', 'value')],
    prevent_initial_call=True
)
def execute_attack_scenario(n_clicks, attack_type, severity):
    """Execute selected attack and show results"""
    if not n_clicks or n_clicks == 0:
        return "", None, "", None, None

    try:
        # Generate clean data
        generator = SensorDataGenerator(random_seed=42)
        clean_data = generator.generate(days=1, sampling_interval_seconds=300)  # 5 minutes

        # Generate baseline for detectors
        baseline_data = generator.generate(days=7, sampling_interval_seconds=3600)  # 1 hour

        # Execute attack
        manager = AttackManager()
        attack_result = manager.execute_attack(
            attack_type,
            clean_data.copy(),
            severity=severity,
            random_seed=42
        )

        # Initialize detectors
        spc = StatisticalProcessControl()
        ensemble = AnomalyDetectionEnsemble()
        physics = PhysicsBasedValidation()

        # Fit on baseline
        spc.fit(baseline_data)
        ensemble.fit(baseline_data)
        physics.fit(baseline_data)

        # Detect on all corrupted data using batch mode
        test_samples = attack_result.corrupted_data

        result_spc = spc.detect_batch(test_samples)
        result_ensemble = ensemble.detect_batch(test_samples)
        result_physics = physics.detect_batch(test_samples)

        # Log to audit trail
        audit_logger.log_attack_injection(
            attack_type=attack_type,
            attack_metadata={
                'severity': severity,
                'affected_samples': attack_result.affected_samples,
                'timestamp': datetime.now(timezone.utc).isoformat()
            }
        )

        audit_logger.log_detection('spc', result_spc, attack_type)
        audit_logger.log_detection('ensemble', result_ensemble, attack_type)
        audit_logger.log_detection('physics', result_physics, attack_type)

        # Create status message
        status = dbc.Alert([
            html.H5(f"Attack Executed: {ATTACK_NAMES[attack_type]}", className="mb-2"),
            html.P([
                f"Severity: {severity.title()} | ",
                f"Affected Samples: {attack_result.affected_samples:,} | ",
                f"Corruption Rate: {(attack_result.affected_samples/len(clean_data)*100):.2f}%"
            ], className="mb-0")
        ], color="info")

        # Create visualization
        viz = create_attack_comparison_viz(clean_data, attack_result.corrupted_data, attack_type)

        # Store results
        detection_data = {
            'attack_type': attack_type,
            'severity': severity,
            'spc': {
                'detected': result_spc.is_anomalous,
                'score': float(result_spc.anomaly_score),
                'confidence': float(result_spc.confidence),
                'features': result_spc.affected_features
            },
            'ensemble': {
                'detected': result_ensemble.is_anomalous,
                'score': float(result_ensemble.anomaly_score),
                'confidence': float(result_ensemble.confidence),
                'features': result_ensemble.affected_features
            },
            'physics': {
                'detected': result_physics.is_anomalous,
                'score': float(result_physics.anomaly_score),
                'confidence': float(result_physics.confidence),
                'features': result_physics.affected_features
            }
        }

        # Convert DataFrames to JSON for storage
        clean_json = clean_data.head(100).to_json(date_format='iso', orient='split')

        return status, attack_result.metadata, viz, detection_data, clean_json

    except Exception as e:
        error_msg = dbc.Alert(
            f"Attack execution failed: {str(e)}",
            color="danger"
        )
        return error_msg, None, "", None, None

def create_attack_comparison_viz(clean_data, corrupted_data, attack_type):
    """Create before/after comparison visualization"""

    # Select key sensors to visualize
    sensor_map = {
        'rpm': 'RPM',
        'bearing_temperature_c': 'Bearing Temp (°C)',
        'power_output_mw': 'Power Output (MW)',
        'vibration_hz': 'Vibration (Hz)'
    }

    # Find which sensors exist
    available_sensors = [s for s in sensor_map.keys() if s in clean_data.columns]

    if not available_sensors:
        return html.P("No sensor data available for visualization", className="text-muted")

    # Create subplot figure
    from plotly.subplots import make_subplots

    n_sensors = min(len(available_sensors), 3)
    fig = make_subplots(
        rows=n_sensors, cols=1,
        subplot_titles=[sensor_map.get(s, s) for s in available_sensors[:n_sensors]],
        vertical_spacing=0.1
    )

    for i, sensor in enumerate(available_sensors[:n_sensors], 1):
        # Clean data
        fig.add_trace(
            go.Scatter(
                y=clean_data[sensor].iloc[:100],
                mode='lines',
                name=f'{sensor_map.get(sensor, sensor)} (Clean)',
                line=dict(color=COLORS['success'], width=2),
                opacity=0.7,
                showlegend=(i==1)
            ),
            row=i, col=1
        )

        # Corrupted data
        fig.add_trace(
            go.Scatter(
                y=corrupted_data[sensor].iloc[:100],
                mode='lines',
                name=f'{sensor_map.get(sensor, sensor)} (Attacked)',
                line=dict(color=COLORS['danger'], width=2, dash='dash'),
                showlegend=(i==1)
            ),
            row=i, col=1
        )

    fig.update_layout(
        title=f"Sensor Data Comparison: {ATTACK_NAMES[attack_type]}",
        template="plotly_dark",
        height=200 * n_sensors,
        hovermode='x unified',
        showlegend=True
    )

    fig.update_xaxes(title_text="Sample Index")

    return dcc.Graph(figure=fig)

@app.callback(
    Output('detection-results-content', 'children'),
    Input('detection-results-store', 'data')
)
def update_detection_results(results_data):
    """Update detection results display"""
    if not results_data:
        return dbc.Alert(
            "Execute an attack scenario to see detection results",
            color="secondary",
            className="text-center"
        )

    # Extract results
    spc_result = results_data['spc']
    ensemble_result = results_data['ensemble']
    physics_result = results_data['physics']

    # Overall detection
    detectors_detected = sum([
        spc_result['detected'],
        ensemble_result['detected'],
        physics_result['detected']
    ])

    overall_detected = detectors_detected >= 2  # Majority vote

    # Create results display
    return dbc.Row([
        # Overall status
        dbc.Col([
            dbc.Card([
                dbc.CardBody([
                    html.H4("Overall Detection", className="mb-4 text-center fw-bold"),
                    html.H1(
                        "DETECTED" if overall_detected else "MISSED",
                        className="text-center mb-4",
                        style={
                            'color': COLORS['success'] if overall_detected else COLORS['danger'],
                            'fontWeight': 'bold',
                            'fontSize': '3rem'
                        }
                    ),
                    html.P(
                        f"{detectors_detected}/3 detectors flagged anomaly",
                        className="h5 text-muted text-center mb-0"
                    )
                ], style={'padding': '2rem'})
            ], color=COLORS['card'], style={'height': '100%', 'border': '2px solid #2a2a2a'}, className="shadow")
        ], width=4),

        # Individual detector results
        dbc.Col([
            dbc.Card([
                dbc.CardBody([
                    html.H5("Individual Detector Results", className="mb-4 fw-bold"),

                    # SPC
                    html.Div([
                        dbc.Row([
                            dbc.Col([
                                html.H6("Statistical Process Control (SPC)", className="text-muted mb-2"),
                            ], width=8),
                            dbc.Col([
                                dbc.Badge(
                                    "DETECTED" if spc_result['detected'] else "CLEAR",
                                    color="success" if spc_result['detected'] else "secondary",
                                    className="float-end",
                                    style={'fontSize': '0.8rem', 'padding': '0.4rem 0.8rem'}
                                ),
                            ], width=4)
                        ]),
                        html.P(f"Score: {spc_result['score']:.3f} | Confidence: {spc_result['confidence']:.1%}",
                               className="small text-muted mb-1"),
                        html.Small(f"Affected: {', '.join(spc_result['features'][:3]) if spc_result['features'] else 'None'}",
                                  className="text-info")
                    ], className="mb-4 pb-3", style={'borderBottom': '1px solid #2a2a2a'}),

                    # Ensemble
                    html.Div([
                        dbc.Row([
                            dbc.Col([
                                html.H6("Anomaly Detection Ensemble", className="text-muted mb-2"),
                            ], width=8),
                            dbc.Col([
                                dbc.Badge(
                                    "DETECTED" if ensemble_result['detected'] else "CLEAR",
                                    color="success" if ensemble_result['detected'] else "secondary",
                                    className="float-end",
                                    style={'fontSize': '0.8rem', 'padding': '0.4rem 0.8rem'}
                                ),
                            ], width=4)
                        ]),
                        html.P(f"Score: {ensemble_result['score']:.3f} | Confidence: {ensemble_result['confidence']:.1%}",
                               className="small text-muted mb-1"),
                        html.Small(f"Affected: {', '.join(ensemble_result['features'][:3]) if ensemble_result['features'] else 'None'}",
                                  className="text-info")
                    ], className="mb-4 pb-3", style={'borderBottom': '1px solid #2a2a2a'}),

                    # Physics
                    html.Div([
                        dbc.Row([
                            dbc.Col([
                                html.H6("Physics-Based Validation", className="text-muted mb-2"),
                            ], width=8),
                            dbc.Col([
                                dbc.Badge(
                                    "DETECTED" if physics_result['detected'] else "CLEAR",
                                    color="success" if physics_result['detected'] else "secondary",
                                    className="float-end",
                                    style={'fontSize': '0.8rem', 'padding': '0.4rem 0.8rem'}
                                ),
                            ], width=4)
                        ]),
                        html.P(f"Score: {physics_result['score']:.3f} | Confidence: {physics_result['confidence']:.1%}",
                               className="small text-muted mb-1"),
                        html.Small(f"Affected: {', '.join(physics_result['features'][:3]) if physics_result['features'] else 'None'}",
                                  className="text-info")
                    ])
                ], style={'padding': '2rem'})
            ], color=COLORS['card'], style={'height': '100%', 'border': '1px solid #2a2a2a'}, className="shadow-sm")
        ], width=8)
    ])

@app.callback(
    [Output('chain-verification-result', 'children'),
     Output('system-status', 'children'),
     Output('status-detail', 'children')],
    Input('verify-chain-btn', 'n_clicks'),
    prevent_initial_call=False
)
def verify_audit_chain(n_clicks):
    """Verify audit log chain integrity"""
    try:
        is_valid = audit_logger.verify_chain()
        tampering_issues = audit_logger.detect_tampering()

        if is_valid and not tampering_issues:
            result = dbc.Alert([
                html.H5("Chain Integrity Verified", className="mb-2"),
                html.P("All HMAC signatures valid. No tampering detected.", className="mb-0")
            ], color="success")
            status = "SECURE"
            detail = "No tampering detected"

        else:
            result = dbc.Alert([
                html.H5("Chain Integrity Issues Detected", className="mb-2"),
                html.P([
                    "The following issues were found:",
                    html.Ul([html.Li(issue) for issue in tampering_issues])
                ])
            ], color="danger")
            status = "COMPROMISED"
            detail = "Tampering detected!"

        return result, status, detail

    except Exception as e:
        result = dbc.Alert(
            f"Error verifying chain: {str(e)}",
            color="warning"
        )
        return result, "UNKNOWN", "Verification error"

@app.callback(
    Output('audit-log-entries', 'children'),
    Input('interval-component', 'n_intervals')
)
def update_audit_log_display(n):
    """Display recent audit log entries"""
    try:
        entries = audit_logger.load_entries()

        if not entries:
            return dbc.Alert("No audit entries yet", color="secondary", className="text-center")

        # Show last 10 entries
        recent_entries = entries[-10:][::-1]  # Reverse to show newest first

        table_rows = []
        for entry in recent_entries:
            table_rows.append(
                html.Tr([
                    html.Td(entry.timestamp[:19], className="small"),
                    html.Td(
                        dbc.Badge(entry.audit_type, color="primary" if entry.audit_type == "detection" else "warning"),
                        className="small"
                    ),
                    html.Td(entry.component, className="small"),
                    html.Td(entry.entry_id[:16] + "...", className="small text-muted"),
                    html.Td(entry.hmac_signature[:16] + "...", className="small text-muted font-monospace")
                ])
            )

        table = dbc.Table([
            html.Thead([
                html.Tr([
                    html.Th("Timestamp"),
                    html.Th("Type"),
                    html.Th("Component"),
                    html.Th("Entry ID"),
                    html.Th("HMAC Signature")
                ])
            ]),
            html.Tbody(table_rows)
        ], bordered=True, hover=True, responsive=True, size="sm", color="dark")

        return table

    except Exception as e:
        return dbc.Alert(f"Error loading audit log: {str(e)}", color="danger")

#############################################################################
# HEALTH CHECK ENDPOINT
#############################################################################

@app.server.route('/health')
def health_check():
    """Health check endpoint for Docker"""
    return {'status': 'healthy', 'timestamp': datetime.now(timezone.utc).isoformat()}

#############################################################################
# MAIN ENTRY POINT
#############################################################################

if __name__ == '__main__':
    port = int(os.environ.get('DASHBOARD_PORT', 8050))
    debug = os.environ.get('DEBUG', 'True').lower() == 'true'

    print("\n" + "="*70)
    print("POWER PLANT AI AUDITING SYSTEM - DASHBOARD")
    print("="*70)
    print(f"\nDashboard URL: http://localhost:{port}")
    print(f"Debug Mode: {debug}")
    print(f"Status: Ready for demonstration\n")
    print("="*70 + "\n")

    app.run(
        debug=debug,
        host='0.0.0.0',
        port=port
    )
