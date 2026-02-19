import os
import time
import hashlib
import shutil
import clamd
import psycopg2
import requests
from datetime import datetime
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

# ============================================================
# CONFIGURATION - reads from docker-compose.yml automatically
# ============================================================
DB_CONFIG = {
    'host': os.getenv('DB_HOST', 'localhost'),
    'database': os.getenv('DB_NAME', 'malware_detection'),
    'user': os.getenv('DB_USER', 'admin'),
    'password': os.getenv('DB_PASSWORD', 'SecurePass123!')
}

CLAMAV_HOST = os.getenv('CLAMAV_HOST', 'localhost')
CLAMAV_PORT = 3310
VIRUSTOTAL_API_KEY = os.getenv('VIRUSTOTAL_API_KEY', '')
WATCH_DIR = '/app/watch'
QUARANTINE_DIR = '/app/quarantine'

THREAT_LEVELS = {
    'critical': 80,
    'high': 50,
    'medium': 20,
    'low': 0
}

# ============================================================
# MAIN SCANNER CLASS
# ============================================================
class MalwareScanner:
    def __init__(self):
        self.db_conn = None
        self.clamav = None
        self.connect_services()

    def connect_services(self):
        # Connect to PostgreSQL database
        try:
            self.db_conn = psycopg2.connect(**DB_CONFIG)
            print("✅ Scanner: Connected to database")
        except Exception as e:
            print(f"⏳ Waiting for database: {e}")
            time.sleep(5)
            return self.connect_services()

        # Connect to ClamAV antivirus
        try:
            self.clamav = clamd.ClamAV(CLAMAV_HOST, CLAMAV_PORT)
            while True:
                try:
                    self.clamav.ping()
                    print("✅ Scanner: Connected to ClamAV")
                    break
                except:
                    print("⏳ Waiting for ClamAV (first time takes 10-15 mins)...")
                    time.sleep(15)
        except Exception as e:
            print(f"❌ ClamAV error: {e}")

    def calculate_hash(self, filepath):
        """Create unique fingerprint of file"""
        sha256 = hashlib.sha256()
        with open(filepath, 'rb') as f:
            for chunk in iter(lambda: f.read(4096), b""):
                sha256.update(chunk)
        return sha256.hexdigest()

    def check_virustotal(self, file_hash):
        """Check if file is known malware on VirusTotal"""
        if not VIRUSTOTAL_API_KEY:
            return None, None
        url = f"https://www.virustotal.com/api/v3/files/{file_hash}"
        headers = {"x-apikey": VIRUSTOTAL_API_KEY}
        try:
            response = requests.get(url, headers=headers, timeout=10)
            if response.status_code == 200:
                data = response.json()
                stats = data['data']['attributes']['last_analysis_stats']
                malicious = stats.get('malicious', 0)
                total = sum(stats.values())
                return malicious, total
        except:
            pass
        return None, None

    def get_ml_prediction(self, file_hash):
        """Get ML model prediction from database"""
        try:
            cursor = self.db_conn.cursor()
            cursor.execute(
                "SELECT prediction_score, is_malware FROM ml_predictions WHERE file_hash = %s ORDER BY prediction_time DESC LIMIT 1",
                (file_hash,)
            )
            result = cursor.fetchone()
            cursor.close()
            if result:
                return result[0], result[1]
        except:
            pass
        return None, None

    def get_threat_level(self, vt_detections, vt_total, ml_score=None):
        """Determine how dangerous the file is"""
        if vt_total and vt_total > 0:
            percentage = (vt_detections / vt_total) * 100
            for level, threshold in THREAT_LEVELS.items():
                if percentage >= threshold:
                    return level
        if ml_score and ml_score > 0.8:
            return 'high'
        elif ml_score and ml_score > 0.5:
            return 'medium'
        return 'unknown'

    def scan_file(self, filepath):
        """Main scan function - scans a single file"""
        print(f"\n🔍 Scanning: {filepath}")
        try:
            filename = os.path.basename(filepath)
            file_size = os.path.getsize(filepath)
            file_hash = self.calculate_hash(filepath)

            malware_detected = False
            malware_name = None
            detection_method = 'signature'

            # STEP 1: Scan with ClamAV (signature detection)
            scan_result = self.clamav.scan(filepath)
            if scan_result:
                for file, (status, virus_name) in scan_result.items():
                    if status == 'FOUND':
                        malware_detected = True
                        malware_name = virus_name
                        print(f"⚠️  ClamAV DETECTED: {virus_name}")

            # STEP 2: Check VirusTotal (crowd detection)
            vt_detections, vt_total = self.check_virustotal(file_hash)
            if vt_detections and vt_detections > 5:
                malware_detected = True
                if not malware_name:
                    malware_name = f"VT.Generic ({vt_detections}/{vt_total} engines)"
                detection_method = 'virustotal'

            # STEP 3: Check ML prediction
            time.sleep(2)
            ml_score, ml_is_malware = self.get_ml_prediction(file_hash)
            if ml_is_malware:
                malware_detected = True
                if not malware_name:
                    malware_name = f"ML.Suspicious (Confidence: {ml_score:.2%})"
                detection_method = 'machine_learning'

            # STEP 4: If malware found, quarantine it
            if malware_detected:
                quarantine_path = os.path.join(QUARANTINE_DIR, f"{file_hash}_{filename}")
                shutil.move(filepath, quarantine_path)
                print(f"🔒 QUARANTINED: {quarantine_path}")
                threat_level = self.get_threat_level(
                    vt_detections or 0, vt_total or 1, ml_score
                )
                self.log_detection(
                    filename=filename,
                    filepath=quarantine_path,
                    file_hash=file_hash,
                    malware_name=malware_name,
                    threat_level=threat_level,
                    file_size=file_size,
                    vt_detections=vt_detections,
                    vt_total=vt_total,
                    ml_score=ml_score,
                    ml_prediction='malware' if ml_is_malware else 'clean',
                    detection_method=detection_method
                )
                return True
            else:
                print("✅ File is CLEAN")
                return False

        except Exception as e:
            print(f"❌ Scan error: {e}")
            return False

    def log_detection(self, **kwargs):
        """Save detection to database"""
        try:
            cursor = self.db_conn.cursor()
            query = """
                INSERT INTO detections
                (filename, filepath, file_hash, malware_name, threat_level,
                 file_size, virustotal_detections, virustotal_total, ml_score,
                 ml_prediction, detection_method)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            """
            cursor.execute(query, (
                kwargs.get('filename'), kwargs.get('filepath'),
                kwargs.get('file_hash'), kwargs.get('malware_name'),
                kwargs.get('threat_level'), kwargs.get('file_size'),
                kwargs.get('vt_detections'), kwargs.get('vt_total'),
                kwargs.get('ml_score'), kwargs.get('ml_prediction'),
                kwargs.get('detection_method')
            ))
            self.db_conn.commit()
            cursor.close()
            print("📝 Detection logged to database")
        except Exception as e:
            print(f"❌ Logging error: {e}")

# ============================================================
# FILE WATCHER - detects new files in watch folder
# ============================================================
class FileWatcher(FileSystemEventHandler):
    def __init__(self, scanner):
        self.scanner = scanner

    def on_created(self, event):
        """Called automatically when new file appears"""
        if not event.is_directory:
            time.sleep(2)  # Wait for file to finish copying
            self.scanner.scan_file(event.src_path)

# ============================================================
# MAIN - starts everything
# ============================================================
def main():
    print("🚀 Malware Scanner Starting...")
    scanner = MalwareScanner()
    os.makedirs(WATCH_DIR, exist_ok=True)

    event_handler = FileWatcher(scanner)
    observer = Observer()
    observer.schedule(event_handler, WATCH_DIR, recursive=True)
    observer.start()

    print(f"👀 Watching folder: {WATCH_DIR}")
    print("📊 Dashboard: http://localhost:8080")
    print("\n💡 Drop any file into the 'watch' folder to scan it!")

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        observer.stop()
        print("\n👋 Scanner shutting down...")
    observer.join()

if __name__ == "__main__":
    main()