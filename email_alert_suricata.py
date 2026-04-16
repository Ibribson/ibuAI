import json
import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
import time
import os

# Fichier de logs de Suricata
log_path = "/var/log/suricata/eve.json"

# Infos de ton email
sender_email = "ibsonlaye64@gmail.com"
receiver_email = "certifiedibuu@gmail.com"
password = "nrop wgcd gsbz xuof"

def send_email(alert_msg):
    msg = MIMEMultipart()
    msg['From'] = sender_email
    msg['To'] = receiver_email
    msg['Subject'] = "🚨 Alerte Suricata"

    msg.attach(MIMEText(alert_msg, 'plain'))

    try:
        with smtplib.SMTP_SSL("smtp.gmail.com", 465) as server:
            server.login(sender_email, password)
            server.send_message(msg)
        print("Email envoyé !")
    except Exception as e:
        print("Erreur d’envoi :", e)

def monitor_suricata():
    print("Surveillance en cours...")
    with open(log_path, 'r') as file:
        file.seek(0, os.SEEK_END)  # Aller à la fin du fichier

        while True:
            line = file.readline()
            if not line:
                time.sleep(1)
                continue

            try:
                event = json.loads(line)
                if event.get("event_type") == "alert":
                    alert_msg = f"""
Alerte détectée :
- Signature : {event['alert']['signature']}
- Niveau : {event['alert']['severity']}
- Source IP : {event['src_ip']}:{event.get('src_port', '')}
- Destination IP : {event['dest_ip']}:{event.get('dest_port', '')}
"""
                    print(alert_msg)
                    send_email(alert_msg)
            except json.JSONDecodeError:
                continue

if __name__ == "__main__":
    monitor_suricata()

