# Website AI Dataset Security Scanner V2

## Overview
Website AI Dataset Security Scanner V2 is a Python-based application designed to identify security risks and quality issues in AI training datasets.

It detects Personally Identifiable Information (PII), suspicious prompt injection patterns, duplicate records, and empty data. It also provides automated dataset cleaning and downloadable security reports.

## Features
- **PII Detection:** Identifies email addresses, phone numbers, Aadhaar numbers, PAN numbers, and other sensitive patterns.
- **Prompt Injection Detection:** Detects suspicious instructions and potential prompt poisoning.
- **Data Quality Analysis:** Identifies duplicate, empty, and problematic records.
- **Automatic Data Cleaning:** Removes selected problematic records and redacts detected PII.
- **Security Verdict:** Classifies datasets as APPROVED, NEEDS_REVIEW, or BLOCKED.
- **Report Generation:** Generates JSON and PDF security reports.
- **Web Interface:** Provides an interactive dashboard using Streamlit.

## Technologies Used
- Python
- Streamlit
- Pandas
- ReportLab

## Project Structure

```text
website_ai_scanner_v2/
│
├── scanner/
│   ├── __init__.py
│   ├── detectors.py
│   ├── scanner.py
│   ├── report.py
│   ├── cli.py
│   └── __main__.py
│
├── examples/
│   └── sample_unsafe.csv
│
├── streamlit_app.py
├── requirements.txt
└── README.md
```

## Installation

### 1. Clone the repository

```bash
git clone https://github.com/YOUR-USERNAME/website-ai-dataset-security-scanner-v2.git
```

### 2. Open the project folder

```bash
cd website-ai-dataset-security-scanner-v2
```

### 3. Install dependencies

```bash
python -m pip install -r requirements.txt
```

## Run the Web Application

```bash
python -m streamlit run streamlit_app.py
```

Open your browser at:

```text
http://localhost:8501
```

## Run the Command-Line Scanner

```bash
python -m scanner scan --input examples/sample_unsafe.csv --auto-clean --pdf
```

## Supported Dataset Formats
- CSV
- JSON
- JSONL
- TXT

## Expected Output
The scanner generates:
- Security findings
- Dataset quality information
- Overall security verdict
- Cleaned dataset
- JSON report
- PDF report

## Applications
- AI training dataset validation
- Data privacy protection
- Dataset quality checking
- Preliminary prompt injection screening
- AI data preparation

## Limitations
This project uses rule-based detection. It cannot guarantee detection of every privacy risk or prompt injection attempt. It should be used as a preliminary screening tool, not as a complete security audit.

## Author
**Mamidi Harshitha Reddy**

BTech Student

Holy Mary Institute of Technology and Science

## License
This project is intended for educational and academic purposes.