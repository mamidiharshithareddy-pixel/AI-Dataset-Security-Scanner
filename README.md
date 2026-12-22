# Website AI Dataset Security Scanner V2

A Python project for screening text datasets before they are used in AI/ML fine-tuning workflows.

## Features
- Detects common PII patterns: email, Indian phone numbers, Aadhaar-like numbers, PAN-like IDs, payment-card-like numbers, API tokens, JWTs and private-key headers.
- Heuristic prompt-poisoning checks for instruction override, jailbreak-style phrases and common script payload markers.
- Basic data-quality checks: empty samples, very short text, encoding replacement characters and repetitive text.
- Duplicate detection, risk scoring, JSON report, optional cleaned JSONL and PDF report.
- CLI and Streamlit browser interface.
- Human approval gate. A scan result is not a guarantee that a dataset is safe.

## Project structure
```text
website_ai_scanner_v2/
├── scanner/
│   ├── __init__.py
│   ├── detectors.py
│   ├── scanner.py
│   ├── report.py
│   ├── cli.py
│   └── __main__.py
├── examples/
│   └── sample_unsafe.csv
├── streamlit_app.py
├── requirements.txt
└── README.md
```

## Setup (Windows)
1. Install Python 3.10 or newer from https://www.python.org/downloads/.
2. Extract this project ZIP.
3. Open the project folder in VS Code.
4. Open Terminal → New Terminal.
5. Create and activate a virtual environment:
   ```powershell
   py -m venv .venv
   .\.venv\Scripts\Activate.ps1
   ```
   If PowerShell blocks activation, use Command Prompt:
   ```bat
   .venv\Scripts\activate.bat
   ```
6. Install dependencies:
   ```bash
   python -m pip install -r requirements.txt
   ```

## Run the command-line scanner
```bash
python -m scanner scan --input examples/sample_unsafe.csv --auto-clean --pdf
```
Outputs are written to `output/`:
- `report.json` – complete findings
- `cleaned_dataset.jsonl` – cleaned records (when `--auto-clean` is used)
- `report.pdf` – summary report (when `--pdf` is used)

Approve only after reviewing the report:
```bash
python -m scanner approve --report output/report.json
```
The approval command asks for the exact word `YES`. It writes `output/approval.json`. A BLOCKED result cannot be approved.

## Run the Streamlit web interface
```bash
streamlit run streamlit_app.py
```
Open the local address shown in the terminal (usually http://localhost:8501). Upload a CSV, JSON, JSONL or TXT file, scan it, review findings, and download the JSON report, cleaned JSONL and PDF.

## Input formats
- CSV: recognizes `prompt`/`text` and `completion`/`response`/`output` columns. If no recognized text columns exist, it scans all cell values.
- JSON/JSONL: recognizes prompt/text and completion/output fields; other scalar fields are included in the scanned text.
- TXT: one sample per non-empty line.

## Important limitations
- This is an educational, rule-based prototype, not a certified security product.
- Pattern matching can produce false positives and false negatives.
- It does not prove that data is legally collected, licensed, consented, accurate or suitable for training.
- Review flagged records manually and follow your institution's privacy/security requirements.
- Do not upload real personal data, secrets or confidential datasets to a public/demo deployment.
