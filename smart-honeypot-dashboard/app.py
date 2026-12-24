"""
app.py
Main Flask application: serves the Live Threat Intelligence Dashboard and
its API, and can optionally launch the real honeypot listeners + demo
generator as background threads.

Run:
    python app.py                  # dashboard only (use with run_honeypot.py separately)
    python app.py --with-honeypot  # dashboard + real honeypot services together
    python app.py --demo           # dashboard + demo data generator (safe, no open ports)
"""

import argparse
import queue

from flask import Flask, render_template, jsonify, request, send_file, Response

from honeypot.database import init_db, get_recent_attacks, get_stats, get_map_points, clear_all
from honeypot import demo_generator
from honeypot import report_generator

app = Flask(__name__)

# Simple in-memory queue used to push new events to any open SSE connections
_subscribers = []


def _broadcast(event):
    for q in list(_subscribers):
        try:
            q.put_nowait(event)
        except Exception:
            pass


@app.route("/")
def dashboard():
    return render_template("dashboard.html")


@app.route("/api/stats")
def api_stats():
    return jsonify(get_stats())


@app.route("/api/logs")
def api_logs():
    limit = int(request.args.get("limit", 50))
    return jsonify(get_recent_attacks(limit=limit))


@app.route("/api/map")
def api_map():
    return jsonify(get_map_points())


@app.route("/api/stream")
def api_stream():
    """Server-Sent Events stream for real-time log push to the dashboard."""
    def gen():
        q = queue.Queue()
        _subscribers.append(q)
        try:
            while True:
                event = q.get()
                yield f"data: {_to_json(event)}\n\n"
        finally:
            _subscribers.remove(q)

    return Response(gen(), mimetype="text/event-stream")


def _to_json(event):
    import json
    return json.dumps(event, default=str)


@app.route("/api/demo/start", methods=["POST"])
def api_demo_start():
    started = demo_generator.start(log_callback=_broadcast)
    return jsonify({"running": True, "already_running": not started})


@app.route("/api/demo/stop", methods=["POST"])
def api_demo_stop():
    demo_generator.stop()
    return jsonify({"running": False})


@app.route("/api/demo/status")
def api_demo_status():
    return jsonify({"running": demo_generator.is_running()})


@app.route("/api/demo/seed", methods=["POST"])
def api_demo_seed():
    n = int(request.json.get("n", 200)) if request.is_json else 200
    demo_generator.seed_bulk(n)
    return jsonify({"seeded": n})


@app.route("/api/clear", methods=["POST"])
def api_clear():
    clear_all()
    return jsonify({"cleared": True})


@app.route("/api/export/csv")
def export_csv():
    buf = report_generator.generate_csv()
    return send_file(buf, mimetype="text/csv", as_attachment=True,
                      download_name="honeypot_attack_log.csv")


@app.route("/api/export/pdf")
def export_pdf():
    buf = report_generator.generate_pdf()
    return send_file(buf, mimetype="application/pdf", as_attachment=True,
                      download_name="threat_intelligence_report.pdf")


def main():
    parser = argparse.ArgumentParser(description="Smart Honeypot & Threat Intelligence Dashboard")
    parser.add_argument("--with-honeypot", action="store_true",
                         help="Also start the real fake-service honeypot listeners")
    parser.add_argument("--demo", action="store_true",
                         help="Also start the simulated demo attack generator")
    parser.add_argument("--seed", type=int, default=0,
                         help="Seed N historical demo events on startup (e.g. --seed 150)")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=5000)
    args = parser.parse_args()

    init_db()

    if args.seed:
        demo_generator.seed_bulk(args.seed)
        print(f"[+] Seeded {args.seed} demo events")

    if args.with_honeypot:
        from honeypot import services
        services.set_log_callback(_broadcast)
        services.start_all()

    if args.demo:
        demo_generator.start(log_callback=_broadcast)
        print("[+] Demo attack generator running in background")

    print(f"[+] Dashboard live at http://{args.host}:{args.port}")
    app.run(host=args.host, port=args.port, debug=False, threaded=True)


if __name__ == "__main__":
    main()
