"""
WebSocket Events
================
Real-time SocketIO event handlers for:
  - Client connections
  - Live alert broadcasting
  - Graph updates
  - Dashboard state sync
"""

from flask_socketio import SocketIO, emit
from datetime import datetime


def register_events(socketio: SocketIO):
    """Register all SocketIO event handlers."""

    @socketio.on("connect")
    def handle_connect():
        print(f"[WebSocket] Client connected")
        emit("server_status", {
            "status": "connected",
            "timestamp": datetime.utcnow().isoformat(),
            "message": "Connected to Threat Intelligence System",
        })

    @socketio.on("disconnect")
    def handle_disconnect():
        print(f"[WebSocket] Client disconnected")

    @socketio.on("request_alerts")
    def handle_request_alerts(data=None):
        """Client requests current alerts."""
        from src.api.routes import get_state
        state = get_state()
        emit("alerts_update", {
            "alerts": state["alerts"][:50],
            "total": len(state["alerts"]),
        })

    @socketio.on("request_graph")
    def handle_request_graph(data=None):
        """Client requests current graph data."""
        from src.api.routes import get_state
        state = get_state()
        emit("graph_update", state.get("graph_data", {"nodes": [], "links": []}))

    @socketio.on("request_metrics")
    def handle_request_metrics(data=None):
        """Client requests model metrics."""
        from src.api.routes import get_state
        state = get_state()
        emit("metrics_update", state.get("metrics", {}))


def broadcast_alert(socketio: SocketIO, alert: dict):
    """Broadcast a new alert to all connected clients."""
    socketio.emit("alert_new", alert)


def broadcast_graph_update(socketio: SocketIO, graph_data: dict):
    """Broadcast graph update to all connected clients."""
    socketio.emit("graph_update", graph_data)
