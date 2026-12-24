"""Flask web application for ThreatGuard alert dashboard."""
from flask import Flask, render_template, request, jsonify, abort
from alert_db import (
    get_alert,
    get_alerts,
    get_alert_count,
    get_severity_counts,
)
import threading
import time
import queue

app = Flask(__name__)
app.config["TEMPLATES_AUTO_RELOAD"] = True

# Security: only allow localhost access
ALLOWED_HOSTS = {"127.0.0.1", "localhost"}


def _check_host():
    """Validate Host header to prevent DNS rebinding / host header attacks."""
    host = request.headers.get("Host", "")
    # Extract hostname without port
    hostname = host.split(":")[0].lower()
    if hostname not in ALLOWED_HOSTS:
        abort(403, description="Forbidden: Invalid Host header")


# In-memory storage for SSE connections (for real-time updates)
_sse_connections = []
_sse_lock = threading.Lock()


@app.before_request
def _before_request():
    """Run security checks before each request."""
    _check_host()


def notify_sse_clients():
    """Notify all SSE clients of new alert."""
    with _sse_lock:
        for q in list(_sse_connections):
            try:
                q.put_nowait(True)
            except Exception:
                pass


@app.route("/")
def index():
    """Main alert list page with search and filter."""
    severity = request.args.get("severity", "")
    search = request.args.get("search", "")
    page = int(request.args.get("page", 1))
    per_page = 20
    offset = (page - 1) * per_page

    alerts = get_alerts(severity=severity or None, search=search or None, limit=per_page, offset=offset)
    total = get_alert_count(severity=severity or None, search=search or None)
    severity_counts = get_severity_counts()

    total_pages = (total + per_page - 1) // per_page

    return render_template(
        "index.html",
        alerts=alerts,
        severity=severity,
        search=search,
        page=page,
        total_pages=total_pages,
        total=total,
        severity_counts=severity_counts,
    )


@app.route("/alert/<int:alert_id>")
def alert_detail(alert_id):
    """Alert detail page."""
    alert = get_alert(alert_id)
    if not alert:
        abort(404)
    return render_template("detail.html", alert=alert)


@app.route("/api/alerts")
def api_alerts():
    """API endpoint for alert list (JSON) - used for auto-refresh."""
    severity = request.args.get("severity", "")
    search = request.args.get("search", "")
    limit = int(request.args.get("limit", 20))
    offset = int(request.args.get("offset", 0))

    alerts = get_alerts(severity=severity or None, search=search or None, limit=limit, offset=offset)
    total = get_alert_count(severity=severity or None, search=search or None)

    return jsonify({
        "alerts": alerts,
        "total": total,
        "has_more": offset + len(alerts) < total,
    })


@app.route("/api/alert/<int:alert_id>")
def api_alert_detail(alert_id):
    """API endpoint for alert detail (JSON)."""
    alert = get_alert(alert_id)
    if not alert:
        abort(404)
    return jsonify(alert)


@app.route("/api/stats")
def api_stats():
    """API endpoint for severity counts."""
    return jsonify(get_severity_counts())


@app.route("/events")
def events():
    """Server-Sent Events endpoint for real-time updates."""
    def generate():
        q = queue.Queue()
        with _sse_lock:
            _sse_connections.append(q)
        try:
            yield "data: connected\n\n"
            while True:
                try:
                    # Wait for notification (with timeout to send keep-alive)
                    q.get(timeout=30)
                    # Send event with current stats
                    yield f"data: {jsonify(get_severity_counts()).get_data(as_text=True)}\n\n"
                except queue.Empty:
                    # Send keep-alive comment
                    yield ": keep-alive\n\n"
        finally:
            with _sse_lock:
                if q in _sse_connections:
                    _sse_connections.remove(q)
    return app.response_class(generate(), mimetype="text/event-stream")


def run_web_server(host: str = "127.0.0.1", port: int = 5000):
    """Run the Flask web server."""
    app.run(host=host, port=port, debug=False, threaded=True, use_reloader=False)


def start_web_server(port: int = 5000):
    """Start the web server in a background thread."""
    thread = threading.Thread(target=run_web_server, args=("127.0.0.1", port), daemon=False)
    thread.start()
    # Give it a moment to start
    time.sleep(0.5)
    return thread


# Trigger SSE notification when a new alert is added
# This is called from guard.py after adding an alert
def trigger_alert_notification():
    notify_sse_clients()