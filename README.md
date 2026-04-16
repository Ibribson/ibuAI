# IbuAI Suricata Alert Project

A small Python project that trains a supervised model on the KDD intrusion dataset and uses it to filter Suricata IDS alerts in real time.

## Project Overview

This repo contains tools to:
- train an XGBoost classifier using a modified KDD dataset (`train_model.py`)
- monitor Suricata `eve.json` alerts and classify them with the trained model (`suricata_ai_alert.py`)
- send email notifications when the model confirms a real attack

## Repository Structure

- `train_model.py`: trains a binary `normal` vs `attack` model and saves `suricata_model_xgb.pkl` and `suricata_scaler.pkl`
- `suricata_ai_alert.py`: monitors Suricata JSON logs, predicts alerts, and sends email notifications for confirmed attacks
- `email_alert_suricata.py`: another script in this repo, currently responsible for loading the same model/scaler and monitoring Suricata alerts with email notification logic
- `KDDTrain+.txt` / `KDDTest+.txt`: KDD dataset files used to train and validate the model
- `suricata_model_xgb.pkl`: trained XGBoost classifier
- `suricata_scaler.pkl`: scaler used for feature normalization

## How It Works

### Training
`train_model.py`:
- reads `KDDTrain+.txt`
- extracts a subset of features and converts labels to binary
- generates synthetic port and packet count fields
- trains an `XGBClassifier`
- saves the model and scaler to disk

### Real-time alert processing
`suricata_ai_alert.py` and `email_alert_suricata.py`:
- tail the Suricata JSON log file at `/var/log/suricata/eve.json`
- parse each alert line
- extract matching numeric features
- scale features with the saved scaler
- classify with the saved XGBoost model
- send an email if the alert is predicted as a real attack

## Getting Started

### Prerequisites
- Python 3.8+ recommended
- Suricata installed and configured to write `eve.json`
- `KDDTrain+.txt` available in the repository
- Email account and SMTP credentials configured securely

### Install dependencies

```bash
python -m pip install pandas numpy scikit-learn xgboost joblib
```

### Train the model

```bash
python train_model.py
```

This creates:
- `suricata_model_xgb.pkl`
- `suricata_scaler.pkl`

### Run the AI alert monitor

```bash
python suricata_ai_alert.py
```

## Important Security Notes

- Do not keep plaintext SMTP credentials in source code for production.
- Replace any email configuration with environment variables or a secure secrets manager.
- Confirm the Suricata log path (`/var/log/suricata/eve.json`) matches your installation.

## Customization

You can adapt this project by:
- refining feature extraction from Suricata JSON alerts
- using additional Suricata fields such as `alert.severity`, `flow.state`, or protocol metadata
- converting the model pipeline to use saved preprocessing and feature engineering steps
- adding a `.gitignore` file for `venv/`, model artifacts, and credential files

## Notes

- The model is trained on a simplified feature set derived from the KDD dataset.
- The project currently uses a fixed `suricata_model_xgb.pkl` and scaler file for prediction.
- `email_alert_suricata.py` appears to contain alternate alert/email logic; the main AI-driven monitoring path is in `suricata_ai_alert.py`.

---

If you want, I can also add a `.gitignore` file and clean up the credential handling in the alert scripts.