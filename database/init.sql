-- Malware detections table
CREATE TABLE IF NOT EXISTS detections (
    id SERIAL PRIMARY KEY,
    filename VARCHAR(500) NOT NULL,
    filepath VARCHAR(1000) NOT NULL,
    file_hash VARCHAR(64) NOT NULL,
    malware_name VARCHAR(500),
    threat_level VARCHAR(50),
    detection_time TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    file_size BIGINT,
    virustotal_detections INTEGER,
    virustotal_total INTEGER,
    ml_score FLOAT,
    ml_prediction VARCHAR(20),
    detection_method VARCHAR(100),
    status VARCHAR(50) DEFAULT 'quarantined'
);

-- ML predictions table
CREATE TABLE IF NOT EXISTS ml_predictions (
    id SERIAL PRIMARY KEY,
    file_hash VARCHAR(64) NOT NULL,
    prediction_score FLOAT NOT NULL,
    is_malware BOOLEAN NOT NULL,
    model_version VARCHAR(50),
    features JSONB,
    prediction_time TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- ML training history
CREATE TABLE IF NOT EXISTS ml_training_history (
    id SERIAL PRIMARY KEY,
    training_date TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    samples_trained INTEGER,
    model_accuracy FLOAT,
    model_version VARCHAR(50),
    dataset_source VARCHAR(100)
);

-- Indexes for performance
CREATE INDEX idx_detection_time ON detections(detection_time DESC);
CREATE INDEX idx_file_hash ON detections(file_hash);
CREATE INDEX idx_ml_hash ON ml_predictions(file_hash);

-- Statistics view
CREATE VIEW detection_stats AS
SELECT 
    DATE(detection_time) as date,
    COUNT(*) as total_detections,
    SUM(CASE WHEN threat_level = 'critical' THEN 1 ELSE 0 END) as critical_threats,
    SUM(CASE WHEN detection_method = 'machine_learning' THEN 1 ELSE 0 END) as ml_detections,
    SUM(CASE WHEN detection_method = 'signature' THEN 1 ELSE 0 END) as signature_detections
FROM detections
GROUP BY DATE(detection_time)
ORDER BY date DESC;