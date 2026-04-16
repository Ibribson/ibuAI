import json
import time
import joblib
import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
import os
from sklearn.exceptions import NotFittedError

# Charger le modèle et le scaler
model = joblib.load("suricata_model_xgb.pkl")
scaler = joblib.load("suricata_scaler.pkl")

# Chemin du fichier eve.json
EVE_PATH = "/var/log/suricata/eve.json"

# Email config (remplace par tes infos)
EMAIL_FROM = "ibsonlaye64@gmail.com"
EMAIL_TO = "certifiedibuu@gmail.com"
SMTP_SERVER = "smtp.gmail.com"
SMTP_PORT = 587
SMTP_USER = "ibsonlaye64@gmail.com"
SMTP_PASS = "orpq uucb eccl maya"

def send_email(subject, body):
    msg = MIMEMultipart()
    msg["From"] = EMAIL_FROM
    msg["To"] = EMAIL_TO
    msg["Subject"] = subject

    msg.attach(MIMEText(body, "plain"))

    try:
        with smtplib.SMTP(SMTP_SERVER, SMTP_PORT) as server:
            server.starttls()
            server.login(SMTP_USER, SMTP_PASS)
            server.sendmail(EMAIL_FROM, EMAIL_TO, msg.as_string())
            print("[📧] Alerte envoyée par email.")
    except Exception as e:
        print(f"[❌] Échec de l'envoi de l'email: {e}")

def extract_features(alert):
    try:
        src_bytes = alert.get("flow", {}).get("bytes_toserver", 0)
        dst_bytes = alert.get("flow", {}).get("bytes_toclient", 0)
        proto = alert.get("proto", "tcp")
        proto_val = 1 if proto == "tcp" else 0
        src_port = alert.get("src_port", 0)
        dest_port = alert.get("dest_port", 0)
        pkts_toserver = alert.get("flow", {}).get("pkts_toserver", 0)
        pkts_toclient = alert.get("flow", {}).get("pkts_toclient", 0)

        features = [src_bytes, dst_bytes, proto_val, src_port, dest_port, pkts_toserver, pkts_toclient]
        return features
    except Exception as e:
        print(f"[⚠️] Erreur lors de l'extraction des features: {e}")
        return None

def monitor_eve_file():
    print("[🔎] Surveillance du fichier eve.json en cours...")
    with open(EVE_PATH, "r") as f:
        f.seek(0, os.SEEK_END)
        while True:
            line = f.readline()
            if not line:
                time.sleep(0.1)
                continue
            try:
                data = json.loads(line)
                if data.get("event_type") == "alert":
                    features = extract_features(data)
                    if features:
                        input_scaled = scaler.transform([features])
                        prediction = model.predict(input_scaled)[0]
                        if prediction == 1:
                            alert_msg = f"Alerte confirmée par IA : {data['alert']['signature']}\n\n{json.dumps(data, indent=2)}"
                            print("[⚠️] ALERTE réelle détectée ! Envoi email...")
                            send_email("🛡️ ALERTE Suricata Confirmée", alert_msg)
                        else:
                            print("[✅] Faux positif ignoré par le modèle IA.")
            except json.JSONDecodeError:
                continue
            except NotFittedError:
                print("[❌] Modèle ou scaler non entraîné.")
                break
            except Exception as e:
                print(f"[❌] Erreur : {e}")

if __name__ == "__main__":
    monitor_eve_file()

