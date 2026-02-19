from flask import Flask, render_template, jsonify
import psycopg2
import os

app = Flask(__name__)

# ============================================================
# DATABASE CONNECTION
# ============================================================
DB_CONFIG = {
    'host': os.getenv('DB_HOST', 'localhost'),
    'database': os.getenv('DB_NAME', 'malware_detection'),
    'user': os.getenv('DB_USER', 'admin'),
    'password': os.getenv('DB_PASSWORD', 'SecurePass123!')
}

def get_db():
    """Create fresh database connection"""
    return psycopg2.connect(**DB_CONFIG)

# ============================================================
# ROUTES - each route powers a part of the dashboard
# ============================================================

@app.route('/')
def index():
    """Serve the main dashboard page"""
    return render_template('index.html')

@app.route('/api/stats')
def get_stats():
    """Get overview statistics for stat cards"""
    conn   = get_db()
    cursor = conn.cursor()

    # Total detections ever
    cursor.execute("SELECT COUNT(*) FROM detections")
    total = cursor.fetchone()[0]

    # Detections today
    cursor.execute("""
        SELECT COUNT(*) FROM detections
        WHERE DATE(detection_time) = CURRENT_DATE
    """)
    today = cursor.fetchone()[0]

    # Critical threats
    cursor.execute("""
        SELECT COUNT(*) FROM detections
        WHERE threat_level = 'critical'
    """)
    critical = cursor.fetchone()[0]

    # ML detections today
    cursor.execute("""
        SELECT COUNT(*) FROM ml_predictions
        WHERE is_malware = TRUE
        AND DATE(prediction_time) = CURRENT_DATE
    """)
    ml_today = cursor.fetchone()[0]

    # Average ML accuracy
    cursor.execute("""
        SELECT ROUND(AVG(model_accuracy)*100, 2)
        FROM ml_training_history
    """)
    ml_accuracy = cursor.fetchone()[0] or 0

    cursor.close()
    conn.close()

    return jsonify({
        'total':       total,
        'today':       today,
        'critical':    critical,
        'ml_today':    ml_today,
        'ml_accuracy': float(ml_accuracy)
    })

@app.route('/api/recent')
def get_recent():
    """Get 20 most recent detections for table"""
    conn   = get_db()
    cursor = conn.cursor()

    cursor.execute("""
        SELECT filename, malware_name, threat_level,
               detection_time, detection_method,
               ml_score, virustotal_detections, virustotal_total
        FROM detections
        ORDER BY detection_time DESC
        LIMIT 20
    """)

    rows = []
    for r in cursor.fetchall():
        rows.append({
            'filename':     r[0],
            'malware_name': r[1],
            'threat_level': r[2],
            'detection_time': r[3].strftime('%Y-%m-%d %H:%M:%S'),
            'method':       r[4],
            'ml_score':     float(r[5]) if r[5] else None,
            'vt_detections':r[6],
            'vt_total':     r[7]
        })

    cursor.close()
    conn.close()
    return jsonify(rows)

@app.route('/api/chart/timeline')
def get_timeline():
    """Get 7-day detection data for line chart"""
    conn   = get_db()
    cursor = conn.cursor()

    cursor.execute("""
        SELECT DATE(detection_time) as date, COUNT(*) as count
        FROM detections
        WHERE detection_time >= CURRENT_DATE - INTERVAL '7 days'
        GROUP BY DATE(detection_time)
        ORDER BY date
    """)

    data = [
        {'date': r[0].strftime('%Y-%m-%d'), 'count': r[1]}
        for r in cursor.fetchall()
    ]
    cursor.close()
    conn.close()
    return jsonify(data)

@app.route('/api/chart/threats')
def get_threats():
    """Get threat level counts for doughnut chart"""
    conn   = get_db()
    cursor = conn.cursor()

    cursor.execute("""
        SELECT threat_level, COUNT(*)
        FROM detections
        GROUP BY threat_level
    """)

    data = [{'level': r[0], 'count': r[1]} for r in cursor.fetchall()]
    cursor.close()
    conn.close()
    return jsonify(data)

@app.route('/api/chart/methods')
def get_methods():
    """Get detection method counts for bar chart"""
    conn   = get_db()
    cursor = conn.cursor()

    cursor.execute("""
        SELECT detection_method, COUNT(*)
        FROM detections
        WHERE detection_method IS NOT NULL
        GROUP BY detection_method
    """)

    data = [{'method': r[0], 'count': r[1]} for r in cursor.fetchall()]
    cursor.close()
    conn.close()
    return jsonify(data)

@app.route('/api/top-malware')
def get_top_malware():
    """Get top 10 most detected malware names"""
    conn   = get_db()
    cursor = conn.cursor()

    cursor.execute("""
        SELECT malware_name, COUNT(*)
        FROM detections
        WHERE malware_name IS NOT NULL
        GROUP BY malware_name
        ORDER BY COUNT(*) DESC
        LIMIT 10
    """)

    data = [{'name': r[0], 'count': r[1]} for r in cursor.fetchall()]
    cursor.close()
    conn.close()
    return jsonify(data)

# ============================================================
# START SERVER
# ============================================================
if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=True)