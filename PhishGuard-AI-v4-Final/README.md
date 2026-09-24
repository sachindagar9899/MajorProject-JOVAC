# PhishGuard-AI v4.0

**Hybrid Real-Time Phishing URL, Website & QR Code Detection Framework**

## What is included
- Real ML pipeline using GradientBoostingClassifier
- Dataset CSV support and automatic demo training when no dataset is present
- Saved `models/phishing_model.joblib`
- ML probability/confidence
- URL lexical feature extraction
- DNS/IP lookup
- TLS certificate inspection
- WHOIS domain-age lookup
- Redirect-chain analysis
- Brand/typosquatting signals
- Website HTML/content analysis
- Password, OTP, card and identity field detection
- Cross-domain form action detection
- Suspicious download-link detection
- Remote-access lure detection
- JavaScript obfuscation signals
- QR URL extraction
- Threat-intelligence adapters (VirusTotal + Google Safe Browsing when API keys are configured)
- Hybrid risk engine combining ML and live evidence
- Attack-purpose classification
- Scan history
- Automatic JSON, TXT and PDF reports
- Stylish terminal UI with 8 modules

## Important scientific limitation
Model accuracy depends on the dataset, feature pipeline and test split.
Do not claim 97.4%, 99%, or 100% accuracy unless this exact project is evaluated
and the metric is reproduced. A high model confidence is not a guarantee that a
website is malicious or safe.

## Setup
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python3 train_model.py
python3 main.py
```

## Optional API keys
Create a `.env` file or export environment variables:

```bash
export VT_API_KEY="your_virustotal_api_key"
export GOOGLE_SAFE_BROWSING_API_KEY="your_google_api_key"
```

Without keys, the scanner still works and clearly reports that API intelligence
is unavailable; it never fabricates blacklist results.

## QR dependency on Kali
```bash
sudo apt install libzbar0
```
