"""Flask dashboard for monitoring requests the WAF blocked."""

import os
from collections import deque
from datetime import date, datetime, timedelta

from flask import Flask, jsonify, render_template

from waf_scripts.config import ATTACK_LOG
from waf_scripts.database import connect, init_db

app = Flask(__name__)

TREND_DAYS = 30


def query(sql, params=()):
    conn = connect()
    try:
        return [dict(row) for row in conn.execute(sql, params).fetchall()]
    finally:
        conn.close()


def collect_stats():
    now = datetime.now()
    since_24h = (now - timedelta(hours=24)).strftime("%Y-%m-%d %H:%M:%S")
    start_day = date.today() - timedelta(days=TREND_DAYS - 1)

    totals = query(
        """
        SELECT COUNT(*) AS total,
               SUM(timestamp >= ?) AS last_24h,
               COUNT(DISTINCT attack_type) AS types,
               COUNT(DISTINCT ip) AS ips
        FROM attacks
        """,
        (since_24h,),
    )[0]

    per_day = {
        row["day"]: row["count"]
        for row in query(
            "SELECT substr(timestamp, 1, 10) AS day, COUNT(*) AS count FROM attacks "
            "WHERE timestamp >= ? GROUP BY day",
            (start_day.isoformat(),),
        )
    }
    days = [(start_day + timedelta(days=i)).isoformat() for i in range(TREND_DAYS)]

    return {
        "total": totals["total"] or 0,
        "last_24h": totals["last_24h"] or 0,
        "type_count": totals["types"] or 0,
        "ip_count": totals["ips"] or 0,
        "dates": days,
        "counts": [per_day.get(d, 0) for d in days],
        "attack_types": query(
            "SELECT attack_type, COUNT(*) AS count FROM attacks GROUP BY attack_type ORDER BY count DESC"
        ),
        "top_ips": query("SELECT ip, COUNT(*) AS count FROM attacks GROUP BY ip ORDER BY count DESC LIMIT 5"),
        "updated": now.strftime("%Y-%m-%d %H:%M:%S"),
    }


def recent_attacks(limit=20):
    return query(
        "SELECT timestamp, ip, method, attack_type, confidence, request FROM attacks "
        "ORDER BY id DESC LIMIT ?",
        (limit,),
    )


def recent_log_lines(limit=20):
    try:
        with open(ATTACK_LOG, encoding="utf-8", errors="replace") as f:
            return [line.rstrip("\n") for line in deque(f, maxlen=limit)]
    except FileNotFoundError:
        return []


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/dashboard")
def dashboard():
    return render_template(
        "dashboard.html",
        stats=collect_stats(),
        attacks=recent_attacks(),
        attack_logs=recent_log_lines(),
    )


@app.route("/api/updates")
def api_updates():
    response = jsonify(
        {"stats": collect_stats(), "attacks": recent_attacks(), "logs": recent_log_lines()}
    )
    response.headers["Cache-Control"] = "no-store"
    return response


if __name__ == "__main__":
    init_db()
    app.run(host="127.0.0.1", port=5000, debug=os.environ.get("FLASK_DEBUG") == "1")
