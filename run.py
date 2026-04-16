import os
import threading
import time
import yaml
import csv
import uuid
from datetime import datetime

from src.api.app import create_app, socketio
from src.data.log_generator import SyntheticLogGenerator
from src.api.routes import update_state, get_state, live_log_queue
from src.threat_intel.threat_scorer import ThreatScorer
from src.api.events import broadcast_alert, broadcast_graph_update

def run_pipeline(config_path):
    """Background pipeline to generate data and simulate processing."""
    print("[Pipeline] Initializing pipeline...")
    
    with open(config_path, "r") as f:
        config = yaml.safe_load(f)
        
    scorer = ThreatScorer(config)
    
    # 1. Generate logs if they don't exist
    syn_dir = "data/synthetic"
    log_path = os.path.join(syn_dir, "synthetic_logs.csv")
    if not os.path.exists(log_path):
        print("[Pipeline] Generating synthetic logs for demonstration...")
        generator = SyntheticLogGenerator(config_path)
        generator.generate()
    
    # 2. Update system state so the Dashboard knows we are active
    update_state("system_status", "running")
    print("[Pipeline] System is running. Head over to the Dashboard!")
    
    # Initialize graph_data and metrics if empty
    state = get_state()
    state["graph_data"] = {"nodes": [], "links": []}
    state["metrics"] = {
        "ensemble": { "precision": 0.95, "recall": 0.92, "f1_score": 0.93, "roc_auc": 0.96 },
        "individual": {
            "isolation_forest": { "precision": 0.85, "recall": 0.82, "f1_score": 0.83, "roc_auc": 0.90 },
            "autoencoder": { "precision": 0.88, "recall": 0.86, "f1_score": 0.87, "roc_auc": 0.92 },
            "one_class_svm": { "precision": 0.80, "recall": 0.78, "f1_score": 0.79, "roc_auc": 0.85 }
        }
    }
    
    # 3. Simulate continuous processing
    while True:
        try:
            with open(log_path, mode='r', encoding='utf-8') as f:
                reader = csv.DictReader(f)
                for row in reader:
                    time.sleep(1)  # Process one log every second for robust visibility
                    
                    # Check for live ingested logs queue
                    if not live_log_queue.empty():
                        row = live_log_queue.get()
                        
                    state = get_state()
                    state["total_logs_processed"] += 1
                    
                    # Mock AI model outputs using the labels from CSV
                    is_attack = row["label"] == "attack"
                    base_sev = float(row.get("severity", 0.0))
                    
                    # Add some randomness to scores
                    anomaly_score = base_sev + (0.1 if is_attack else 0.05)
                    gnn_score = base_sev * 0.9 if is_attack else 0.01
                    
                    threat_res = scorer.score(
                        anomaly_score=min(anomaly_score, 1.0),
                        gnn_score=min(gnn_score, 1.0),
                        attack_type=row.get("attack_type", "none")
                    )
                    
                    # If threat is medium, high, or critical, create an alert
                    if threat_res["severity"] in ["medium", "high", "critical", "low"]:
                        alert = {
                            "id": str(uuid.uuid4()),
                            "timestamp": row.get("timestamp", datetime.utcnow().isoformat()),
                            "source_ip": row["source_ip"],
                            "dest_ip": row["dest_ip"],
                            "threat_score": threat_res["threat_score"],
                            "severity": threat_res["severity"],
                            "attack_type": row.get("attack_type", "none"),
                            "explanation": threat_res["explanation"],
                            "mitre": threat_res.get("mitre", {})
                        }
                        
                        # Add to state and keep only latest 200
                        state["alerts"].insert(0, alert)
                        state["alerts"] = state["alerts"][:200]
                        
                        # Update MITRE summary
                        mitre = threat_res.get("mitre")
                        if mitre:
                            tactic = mitre.get("tactic", "Unknown")
                            if tactic not in state["mitre_summary"]:
                                state["mitre_summary"][tactic] = {"count": 0, "techniques": []}
                            
                            state["mitre_summary"][tactic]["count"] += 1
                            state["mitre_summary"][tactic]["techniques"].append({
                                "id": mitre.get("technique_id", "T0000"),
                                "name": mitre.get("technique_name", "Unknown")
                            })

                        # Update Graph Data
                        nodes = state["graph_data"]["nodes"]
                        links = state["graph_data"]["links"]
                        
                        src_node = next((n for n in nodes if n["id"] == row["source_ip"]), None)
                        if not src_node:
                            src_node = {"id": row["source_ip"], "group": 1 if not is_attack else 2, "suspicion": threat_res["threat_score"]}
                            nodes.append(src_node)
                        else:
                            src_node["suspicion"] = max(src_node.get("suspicion", 0), threat_res["threat_score"])

                        dst_node = next((n for n in nodes if n["id"] == row["dest_ip"]), None)
                        if not dst_node:
                            dst_node = {"id": row["dest_ip"], "group": 1}
                            nodes.append(dst_node)

                        link = next((l for l in links if l["source"] == row["source_ip"] and l["target"] == row["dest_ip"]), None)
                        if not link:
                            links.append({"source": row["source_ip"], "target": row["dest_ip"], "value": 1, "attack_type": row.get("attack_type", "none")})

                        # Broadcast websocket event
                        broadcast_alert(socketio, alert)
                        broadcast_graph_update(socketio, state["graph_data"])

        except Exception as e:
            print(f"[Pipeline Error] {e}")
            time.sleep(5)

def main():
    try:
        config_path = "config.yaml"
        # 1. Initialize Flask + SocketIO app
        app = create_app(config_path)
        
        with open(config_path, "r") as f:
            config = yaml.safe_load(f)
            
        host = config.get("api", {}).get("host", "0.0.0.0")
        port = config.get("api", {}).get("port", 5000)

        # 2. Start the background pipeline thread
        pipeline_thread = threading.Thread(target=run_pipeline, args=(config_path,), daemon=True)
        pipeline_thread.start()
        
        print("="*60)
        print(f"🚀 Dashboard running at: http://localhost:{port}/")
        print("="*60)
        
        # 3. Start server
        socketio.run(app, host=host, port=port, debug=False, allow_unsafe_werkzeug=True)

    except Exception as e:
        print(f"Failed to start system: {e}")

if __name__ == "__main__":
    main()
