🛡️ Phishing URL Detector

This project is a full-stack application designed to detect and classify potentially malicious or phishing URLs. It integrates real-time threat intelligence with a machine learning model to provide users with accurate and instant URL risk analysis.

🔍 What It Does

Users can paste any URL into the web app.

The system then validates it through a multi-layered detection workflow:

VirusTotal API → checks the URL against a global database of malicious reports.

OpenPhish Feed → compares against a real-time denylist of known phishing sites.

Machine Learning Model → trained on the Kaggle Malicious URLs Dataset
, to detect suspicious patterns beyond static lists.

Returns a verdict: Legit or Phishing, along with the source of detection and probability score.

⚙️ Tech Stack

Frontend: Next.js + TypeScript + Material-UI → modern and responsive UI.

Backend: Flask (Python) → REST API serving detection logic.

Machine Learning: scikit-learn (Logistic Regression) trained with Kaggle dataset.

Threat Intelligence: VirusTotal API + OpenPhish feed.
