from __future__ import annotations

from flask import Flask, jsonify, request, send_from_directory
from werkzeug.utils import secure_filename

from . import core


def create_app() -> Flask:
    app = Flask(__name__, static_folder="static")

    core.simulate_arp_spoof()

    @app.get("/")
    def index():
        return send_from_directory(app.static_folder, "index.html")

    @app.get("/api/results")
    def results():
        return jsonify(core.get_results())

    @app.post("/api/simulate")
    def simulate():
        return jsonify({"ok": True, "data": core.simulate_arp_spoof()})

    @app.post("/api/clear")
    def clear():
        core.clear_all()
        return jsonify({"ok": True})

    @app.post("/api/capture/start")
    def capture_start():
        payload = request.get_json(silent=True) or {}
        ok, message = core.start_live_capture(iface=payload.get("iface"))
        return jsonify({"ok": ok, "message": message})

    @app.post("/api/capture/stop")
    def capture_stop():
        core.stop_live_capture()
        return jsonify({"ok": True, "message": "Capture stopped."})

    @app.post("/api/upload/pcap")
    def upload_pcap():
        if "file" not in request.files:
            return jsonify({"ok": False, "error": "No file provided."}), 400

        uploaded_file = request.files["file"]
        if not uploaded_file.filename:
            return jsonify({"ok": False, "error": "Select a PCAP file first."}), 400

        safe_name = secure_filename(uploaded_file.filename)
        save_path = core.UPLOAD_DIR / safe_name
        uploaded_file.save(save_path)

        try:
            data = core.analyze_pcap(save_path)
        except Exception as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400

        return jsonify({"ok": True, "data": data})

    @app.get("/api/scan")
    def scan():
        network_text = request.args.get("range", "192.168.1.0/28")
        demo_mode = request.args.get("demo", "1") != "0"
        try:
            result = core.scan_ip_range(network_text, demo_mode=demo_mode)
        except Exception as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400
        return jsonify({"ok": True, "data": result})

    @app.post("/api/threats/<threat_id>/resolve")
    def resolve(threat_id: str):
        return jsonify({"ok": core.resolve_threat(threat_id)})

    @app.get("/api/arp-table")
    def arp_table():
        return jsonify(core.get_results()["arp_table"])

    return app
