import pandas as pd
import numpy as np
import joblib
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import classification_report
from xgboost import XGBClassifier

# Charger le dataset KDD
df = pd.read_csv("KDDTrain+.txt", header=None)

# Définir les colonnes
df.columns = [
    'duration','protocol_type','service','flag','src_bytes','dst_bytes','land','wrong_fragment','urgent',
    'hot','num_failed_logins','logged_in','num_compromised','root_shell','su_attempted','num_root',
    'num_file_creations','num_shells','num_access_files','num_outbound_cmds','is_host_login','is_guest_login',
    'count','srv_count','serror_rate','srv_serror_rate','rerror_rate','srv_rerror_rate','same_srv_rate',
    'diff_srv_rate','srv_diff_host_rate','dst_host_count','dst_host_srv_count','dst_host_same_srv_rate',
    'dst_host_diff_srv_rate','dst_host_same_src_port_rate','dst_host_srv_diff_host_rate',
    'dst_host_serror_rate','dst_host_srv_serror_rate','dst_host_rerror_rate','dst_host_srv_rerror_rate',
    'label','difficulty'
]

# Sélection des colonnes utiles
df = df[['protocol_type', 'src_bytes', 'dst_bytes', 'label']].copy()

# Encodage protocole
df['proto_val'] = df['protocol_type'].apply(lambda x: 1 if x == 'tcp' else 0)

# Label binaire
df['label'] = df['label'].apply(lambda x: 0 if x == 'normal' else 1)

# Simuler d'autres données
df['src_port'] = np.random.randint(1024, 65535, size=len(df))
df['dest_port'] = np.random.randint(20, 1024, size=len(df))
df['pkts_toserver'] = np.random.randint(1, 20, size=len(df))
df['pkts_toclient'] = np.random.randint(1, 20, size=len(df))

# Sélection finale des features (même noms que dans monitor_eve_file.py)
features = ['src_bytes', 'dst_bytes', 'proto_val', 'src_port', 'dest_port', 'pkts_toserver', 'pkts_toclient']
X = df[features]
y = df['label']

# Split dataset
X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)

# Standardiser les données
scaler = StandardScaler()
X_train_scaled = scaler.fit_transform(X_train)
X_test_scaled = scaler.transform(X_test)

# Entraîner XGBoost
model = XGBClassifier(use_label_encoder=False, eval_metric='logloss')
model.fit(X_train_scaled, y_train)

# Évaluer
y_pred = model.predict(X_test_scaled)
print(classification_report(y_test, y_pred))

# Sauvegarde du modèle et du scaler
joblib.dump(model, "suricata_model_xgb.pkl")
joblib.dump(scaler, "suricata_scaler.pkl")
print("[✅] Modèle et scaler enregistrés (suricata_model_xgb.pkl, suricata_scaler.pkl)")

