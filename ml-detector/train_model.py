import os
import numpy as np
import pandas as pd
import joblib
import psycopg2
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import accuracy_score

# ============================================================
# FILE PATHS
# ============================================================
MODEL_PATH = '/app/models/malware_model.pkl'
SCALER_PATH = '/app/models/scaler.pkl'
FEATURE_PATH = '/app/models/feature_cols.pkl'
DATASET_PATH = '/app/dataset'

DB_CONFIG = {
    'host': os.getenv('DB_HOST', 'localhost'),
    'database': os.getenv('DB_NAME', 'malware_detection'),
    'user': os.getenv('DB_USER', 'admin'),
    'password': os.getenv('DB_PASSWORD', 'SecurePass123!')
}

# ============================================================
# SYNTHETIC DATASET GENERATOR
# Used when no real dataset is available
# ============================================================
def generate_synthetic_dataset(n_samples=10000):
    print("⚙️  No dataset found - generating synthetic training data...")
    print(f"⚙️  Creating {n_samples} fake malware/clean file samples...")
    data = []

    for _ in range(n_samples):
        # 30% malware, 70% clean
        is_malware = np.random.choice([0, 1], p=[0.7, 0.3])

        if is_malware:
            # Malware characteristics
            file_size     = np.random.randint(100000, 10000000)
            entropy       = np.random.uniform(7.0, 8.0)   # High = packed/encrypted
            has_signature = 0                               # No digital signature
            suspicious_ext= 1                               # .exe .dll .bat etc
            null_ratio    = np.random.uniform(0.01, 0.05)
            printable_ratio = np.random.uniform(0.3, 0.6)
        else:
            # Clean file characteristics
            file_size     = np.random.randint(1000, 5000000)
            entropy       = np.random.uniform(4.0, 6.5)   # Normal entropy
            has_signature = np.random.choice([0, 1], p=[0.3, 0.7])
            suspicious_ext= 0
            null_ratio    = np.random.uniform(0.1, 0.3)
            printable_ratio = np.random.uniform(0.7, 0.95)

        data.append({
            'file_size':       file_size,
            'entropy':         entropy,
            'has_signature':   has_signature,
            'suspicious_ext':  suspicious_ext,
            'null_ratio':      null_ratio,
            'printable_ratio': printable_ratio,
            'is_malware':      is_malware
        })

    df = pd.DataFrame(data)
    print(f"✅ Synthetic dataset created: {len(df)} samples")
    return df

# ============================================================
# KAGGLE DATASET LOADER
# Tries to load real dataset if available
# ============================================================
def load_kaggle_dataset():
    if not os.path.exists(DATASET_PATH):
        return None

    csv_files = [f for f in os.listdir(DATASET_PATH) if f.endswith('.csv')]
    if not csv_files:
        return None

    for fname in csv_files:
        fpath = os.path.join(DATASET_PATH, fname)
        print(f"📂 Loading dataset: {fname}")
        try:
            df = pd.read_csv(fpath)
            print(f"✅ Dataset loaded: {len(df)} rows, {len(df.columns)} columns")
            return df
        except Exception as e:
            print(f"⚠️  Could not load {fname}: {e}")

    return None

# ============================================================
# MAIN TRAINING FUNCTION
# ============================================================
def train_model():
    print("\n" + "="*50)
    print("🤖 ML MODEL TRAINING STARTED")
    print("="*50)

    # STEP 1: Load dataset
    df = load_kaggle_dataset()
    dataset_source = 'kaggle'

    if df is None:
        df = generate_synthetic_dataset(10000)
        dataset_source = 'synthetic'

    # STEP 2: Find feature columns
    possible_features = [
        'file_size', 'entropy', 'has_signature',
        'suspicious_ext', 'null_ratio', 'printable_ratio'
    ]
    feature_cols = [c for c in possible_features if c in df.columns]

    # STEP 3: Find label column
    label_col = None
    for col in ['is_malware', 'label', 'class', 'target', 'malware']:
        if col in df.columns:
            label_col = col
            break

    # If no matching columns found, use synthetic
    if not feature_cols or not label_col:
        print("⚠️  Dataset columns don't match - using synthetic data")
        df = generate_synthetic_dataset(10000)
        feature_cols = possible_features
        label_col = 'is_malware'
        dataset_source = 'synthetic'

    print(f"📊 Features used: {feature_cols}")
    print(f"🏷️  Label column: {label_col}")
    print(f"📁 Dataset source: {dataset_source}")

    # STEP 4: Prepare data
    X = df[feature_cols].fillna(0)
    y = df[label_col]

    # STEP 5: Split into training and testing
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42
    )
    print(f"📈 Training samples: {len(X_train)}")
    print(f"🧪 Testing samples: {len(X_test)}")

    # STEP 6: Scale features
    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_test_scaled  = scaler.transform(X_test)

    # STEP 7: Train Random Forest model
    print("\n🌲 Training RandomForest model...")
    model = RandomForestClassifier(
        n_estimators=100,
        max_depth=20,
        random_state=42,
        n_jobs=-1  # Use all CPU cores
    )
    model.fit(X_train_scaled, y_train)

    # STEP 8: Evaluate accuracy
    y_pred = model.predict(X_test_scaled)
    accuracy = accuracy_score(y_test, y_pred)
    print(f"\n✅ Training complete!")
    print(f"🎯 Model Accuracy: {accuracy * 100:.2f}%")

    # STEP 9: Save model to disk
    os.makedirs('/app/models', exist_ok=True)
    joblib.dump(model, MODEL_PATH)
    joblib.dump(scaler, SCALER_PATH)
    joblib.dump(feature_cols, FEATURE_PATH)
    print("💾 Model saved to disk!")

    # STEP 10: Log training to database
    try:
        conn = psycopg2.connect(**DB_CONFIG)
        cursor = conn.cursor()
        cursor.execute("""
            INSERT INTO ml_training_history
            (samples_trained, model_accuracy, model_version, dataset_source)
            VALUES (%s, %s, %s, %s)
        """, (len(X_train), accuracy, 'RandomForest-v1.0', dataset_source))
        conn.commit()
        cursor.close()
        conn.close()
        print("📝 Training history logged to database")
    except Exception as e:
        print(f"⚠️  Could not log training history: {e}")

    print("="*50)
    return model, scaler, feature_cols, accuracy

if __name__ == "__main__":
    train_model()