"""
REST API Routes
================
Provides endpoints for:
  - System status
  - Alert listing & details
  - Attack graph data
  - Model metrics
  - Live log ingestion
  - MITRE ATT&CK mapping
"""

import json
import os
import queue
from datetime import datetime

from flask import Blueprint, current_app, jsonify, request

api_bp = Blueprint("api", __name__)

# Queue for live log ingestion from UI
live_log_queue = queue.Queue()

# In-memory state (populated by main.py pipeline)
_state = {
    "alerts": [],
    "graph_data": {},
    "metrics": {},
    "system_status": "initializing",
    "total_logs_processed": 0,
    "last_updated": None,
    "attack_paths": [],
    "mitre_summary": {},
    "alert_summary": {},
}


def update_state(key: str, value):
    """Update shared API state (called by pipeline)."""
    _state[key] = value
    _state["last_updated"] = datetime.utcnow().isoformat()


def get_state():
    """Get full state dict."""
    return _state


@api_bp.route("/status", methods=["GET"])
def system_status():
    """System health and status."""
    return jsonify({
        "status": _state["system_status"],
        "version": "1.0.0",
        "total_logs_processed": _state["total_logs_processed"],
        "total_alerts": len(_state["alerts"]),
        "last_updated": _state["last_updated"],
        "uptime": "running",
    })


@api_bp.route("/alerts", methods=["GET"])
def get_alerts():
    """Paginated alert listing with optional severity filter."""
    page = request.args.get("page", 1, type=int)
    per_page = request.args.get("per_page", 20, type=int)
    severity = request.args.get("severity")

    alerts = _state["alerts"]

    if severity:
        alerts = [a for a in alerts if a["severity"] == severity]

    total = len(alerts)
    start = (page - 1) * per_page
    end = start + per_page
    paginated = alerts[start:end]

    return jsonify({
        "alerts": paginated,
        "total": total,
        "page": page,
        "per_page": per_page,
        "pages": (total + per_page - 1) // per_page if per_page > 0 else 0,
    })


@api_bp.route("/alerts/<alert_id>", methods=["GET"])
def get_alert_detail(alert_id):
    """Get detailed information for a specific alert."""
    for alert in _state["alerts"]:
        if alert["id"] == alert_id:
            return jsonify(alert)
    return jsonify({"error": "Alert not found"}), 404


@api_bp.route("/graph", methods=["GET"])
def get_graph():
    """Get current attack graph data (D3.js format)."""
    return jsonify(_state.get("graph_data", {"nodes": [], "links": []}))


@api_bp.route("/metrics", methods=["GET"])
def get_metrics():
    """Get model evaluation metrics."""
    return jsonify(_state.get("metrics", {}))


@api_bp.route("/mitre", methods=["GET"])
def get_mitre():
    """Get MITRE ATT&CK mapping summary."""
    return jsonify(_state.get("mitre_summary", {}))


@api_bp.route("/attack-paths", methods=["GET"])
def get_attack_paths():
    """Get detected attack paths."""
    return jsonify({
        "paths": _state.get("attack_paths", []),
        "total": len(_state.get("attack_paths", [])),
    })


@api_bp.route("/alert-summary", methods=["GET"])
def get_alert_summary():
    """Get alert summary statistics."""
    return jsonify(_state.get("alert_summary", {}))


@api_bp.route("/ingest", methods=["POST"])
def ingest_log():
    """
    Ingest a new log entry for real-time analysis.
    Expects JSON with at minimum a 'message' field.
    """
    data = request.get_json()
    if not data or "message" not in data:
        return jsonify({"error": "Missing 'message' field"}), 400

    # Put in the background pipeline queue
    live_log_queue.put({
        "message": data["message"],
        "timestamp": data.get("timestamp", datetime.utcnow().isoformat()),
        "source_ip": data.get("source_ip", "unknown"),
        "dest_ip": data.get("dest_ip", "unknown"),
        "label": "normal", # Default fallback
        "attack_type": "none",
        "severity": 0.0
    })

    return jsonify({
        "status": "ingested",
        "message": "Log entry queued for analysis",
    }), 202


@api_bp.route("/timeline", methods=["GET"])
def get_timeline():
    """Get anomaly score timeline data for charts."""
    alerts = _state["alerts"]
    timeline = []
    for alert in alerts[:200]:  # Limit for performance
        timeline.append({
            "timestamp": alert.get("timestamp", ""),
            "score": alert.get("threat_score", 0),
            "severity": alert.get("severity", "info"),
            "attack_type": alert.get("attack_type", "none"),
        })
    return jsonify({"timeline": timeline})
