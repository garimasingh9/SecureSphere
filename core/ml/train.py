import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
import pickle

def train_model():
    print("[*] Generating synthetic network dataset for Phase 5 (AI Anomaly Detection)...")
    # Features: [packet_size, dst_port, connection_rate, duration]
    # Label: 0 = Normal, 1 = Malicious
    np.random.seed(42)
    
    # Normal Traffic (Low connection rate, normal packet sizes)
    normal_data = np.random.randint(40, 1500, size=(1000, 4))
    normal_data[:, 2] = np.random.randint(1, 15, size=1000) # low connection rate
    normal_labels = np.zeros(1000)
    
    # Malicious Traffic (High connection rate = DDoS/Scan, large sizes)
    malicious_data = np.random.randint(1000, 5000, size=(200, 4))
    malicious_data[:, 2] = np.random.randint(50, 300, size=200) # high connection rate
    malicious_labels = np.ones(200)
    
    X = np.vstack((normal_data, malicious_data))
    y = np.concatenate((normal_labels, malicious_labels))
    
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2)
    
    print("[*] Training AI Anomaly Detection Model (Random Forest)...")
    model = RandomForestClassifier(n_estimators=100, random_state=42)
    model.fit(X_train, y_train)
    
    accuracy = model.score(X_test, y_test)
    print(f"[*] Model Accuracy on unseen traffic: {accuracy * 100:.2f}%")
    
    # Save the model
    with open('anomaly_model.pkl', 'wb') as f:
        pickle.dump(model, f)
    print("[*] Model securely saved to anomaly_model.pkl for real-time inference.")

if __name__ == "__main__":
    train_model()
