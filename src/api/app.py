"""
Flask Application Factory
==========================
Creates and configures the Flask + SocketIO application.
Serves both REST API endpoints and the real-time dashboard.
"""

import os
import yaml

from flask import Flask
from flask_cors import CORS
from flask_socketio import SocketIO

# Global SocketIO instance
socketio = SocketIO()


def create_app(config_path: str = "config.yaml") -> Flask:
    """Create and configure the Flask application."""
    with open(config_path, "r") as f:
        config = yaml.safe_load(f)

    app = Flask(
        __name__,
        static_folder=os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(__file__))), "dashboard"),
        static_url_path="/static",
    )

    # Flask config
    app.config["SECRET_KEY"] = os.urandom(24).hex()
    app.config["APP_CONFIG"] = config

    # CORS
    api_cfg = config.get("api", {})
    CORS(app, origins=api_cfg.get("cors_origins", ["*"]))

    # Register blueprints
    from src.api.routes import api_bp
    app.register_blueprint(api_bp, url_prefix="/api")

    # Register SocketIO events
    from src.api.events import register_events
    register_events(socketio)

    # Dashboard route
    @app.route("/")
    def dashboard():
        dashboard_path = os.path.join(app.static_folder, "index.html")
        if os.path.exists(dashboard_path):
            with open(dashboard_path, "r", encoding="utf-8") as f:
                return f.read()
        return "<h1>Dashboard not found. Run the system first.</h1>", 404

    # Initialize SocketIO
    socketio.init_app(
        app,
        cors_allowed_origins=api_cfg.get("cors_origins", ["*"]),
        async_mode="threading",
    )

    return app
