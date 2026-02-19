import os
import time
import hashlib
import json
import numpy as np
import psycopg2
import joblib
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler
from train_model import train_model

# ============================================================
# FILE PATHS AND CONFIG
# ============================================================
MODEL_PATH   = '/app/models/malware_model.pkl'
SCALER_PATH  = '/app/models/scaler.pkl'
FEATURE_PATH = '/app/models/feature_cols.pkl'
WATCH_DIR    = '/app/watch'

DB_CONFIG = {
    'host': os.getenv('DB_HOST', 'localhost'),
    'database': os.getenv('DB_NAME', 'malware_detection'),
    'user': os.getenv('DB_USER', 'admin'),
    'password': os.getenv('DB_PASSWORD', 'SecurePass123!')
}

# ============================================================
# ML DETECTOR CLASS
# ============================================================
class MLDetector:
    def __init__(self):
        self.db_conn     = None
        self.model       = None
        self.scaler      = None
        self.feature_cols= None
        self.connect_db()
        self.load_model()

    def connect_db(self):
        """Connect to database with retry"""
        while True:
            try:
                self.db_conn = psycopg2.connect(**DB_CONFIG)
                print("✅ ML Detector: Connected to database")
                break
            except Exception as e:
                print(f"⏳ ML waiting for database: {e}")
                time.sleep(5)

    def load_model(self):
        """Load existing model or train new one"""
        if (os.path.exists(MODEL_PATH) and
                os.path.exists(SCALER_PATH) and
                os.path.exists(FEATURE_PATH)):
            # Load saved model
            self.model        = joblib.load(MODEL_PATH)
            self.scaler       = joblib.load(SCALER_PATH)
            self.feature_cols = joblib.load(FEATURE_PATH)
            print("✅ ML Model loaded from disk")
        else:
            # Train new model
            print("⚙️  No saved model found - training new model...")
            self.model, self.scaler, self.feature_cols, acc = train_model()
            print(f"✅ Model ready! Accuracy: {acc:.2%}")

    def calculate_hash(self, filepath):
        """Create unique fingerprint of file"""
        sha256 = hashlib.sha256()
        with open(filepath, 'rb') as f:
            for chunk in iter(lambda: f.read(4096), b""):
                sha256.update(chunk)
        return sha256.hexdigest()

    def calculate_entropy(self, data):
        """
        Measure randomness of file content
        High entropy = likely packed/encrypted = suspicious
        Low entropy  = normal readable content = likely clean
        """
        if not data:
            return 0
        entropy = 0
        for x in range(256):
            p_x = data.count(bytes([x])) / len(data)
            if p_x > 0:
                entropy -= p_x * np.log2(p_x)
        return entropy

    def extract_features(self, filepath):
        """
        Extract characteristics from file
        These features help ML model decide if file is malware
        """
        features = {}
        try:
            # Feature 1: File size
            features['file_size'] = os.path.getsize(filepath)

            # Feature 2: Entropy (randomness)
            with open(filepath, 'rb') as f:
                data = f.read(10000)  # Read first 10KB
            features['entropy'] = self.calculate_entropy(data) if data else 0

            # Feature 3: Suspicious extension check
            ext = os.path.splitext(filepath)[1].lower()
            risky_extensions = ['.exe', '.dll', '.bat', '.cmd',
                                 '.vbs', '.js', '.jar', '.ps1']
            features['suspicious_ext'] = 1 if ext in risky_extensions else 0

            # Feature 4: Digital signature (malware rarely has one)
            features['has_signature'] = 0  # Simplified check

            # Feature 5: Null byte ratio
            features['null_ratio'] = (
                data.count(b'\x00') / len(data) if data else 0
            )

            # Feature 6: Printable characters ratio
            printable = sum(1 for b in data if 32 <= b <= 126)
            features['printable_ratio'] = printable / len(data) if data else 0

            return features

        except Exception as e:
            print(f"❌ Feature extraction error: {e}")
            return None

    def predict(self, filepath):
        """
        Main prediction function
        Returns probability score (0-1) of file being malware
        """
        try:
            file_hash = self.calculate_hash(filepath)
            features  = self.extract_features(filepath)

            if not features:
                return None

            # Build feature vector in correct order
            feature_vector = [
                features.get(col, 0) for col in self.feature_cols
            ]
            feature_vector = np.array(feature_vector).reshape(1, -1)
            feature_scaled = self.scaler.transform(feature_vector)

            # Get prediction
            prediction  = self.model.predict(feature_scaled)[0]
            probability = self.model.predict_proba(feature_scaled)[0][1]

            is_malware = bool(prediction == 1 or probability > 0.7)

            # Save prediction to database
            self.log_prediction(file_hash, probability, is_malware, features)

            # Print result
            status = '🚨 MALWARE' if is_malware else '✅ CLEAN'
            print(f"🤖 ML Result: {status} "
                  f"(score: {probability:.3f}) "
                  f"- {os.path.basename(filepath)}")

            return probability

        except Exception as e:
            print(f"❌ ML prediction error: {e}")
            return None

    def log_prediction(self, file_hash, score, is_malware, features):
        """Save ML prediction result to database"""
        try:
            cursor = self.db_conn.cursor()
            cursor.execute("""
                INSERT INTO ml_predictions
                (file_hash, prediction_score, is_malware, model_version, features)
                VALUES (%s, %s, %s, %s, %s)
            """, (
                file_hash,
                float(score),
                is_malware,
                'RandomForest-v1.0',
                json.dumps(features)
            ))
            self.db_conn.commit()
            cursor.close()
        except Exception as e:
            print(f"❌ Prediction log error: {e}")

# ============================================================
# FILE WATCHER - monitors watch folder for new files
# ============================================================
class MLFileWatcher(FileSystemEventHandler):
    def __init__(self, detector):
        self.detector = detector

    def on_created(self, event):
        """Called when new file appears in watch folder"""
        if not event.is_directory:
            time.sleep(1)
            self.detector.predict(event.src_path)

# ============================================================
# MAIN - starts the ML detector
# ============================================================
def main():
    print("🤖 ML Malware Detector Starting...")

    detector = MLDetector()
    os.makedirs(WATCH_DIR, exist_ok=True)

    event_handler = MLFileWatcher(detector)
    observer = Observer()
    observer.schedule(event_handler, WATCH_DIR, recursive=True)
    observer.start()

    print(f"🔬 ML watching: {WATCH_DIR}")
    print("💡 ML will analyze every file dropped in watch folder")

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        observer.stop()
        print("\n👋 ML Detector shutting down...")
    observer.join()

if __name__ == "__main__":
    main()