# DETECTFLOW

### Automated Security Detection Engineering Platform

DETECTFLOW is a Python-based security detection engineering platform designed to validate, test, and manage Sigma detection rules using automated workflows.

The project aims to make security detection development more reliable through rule validation, event testing, detection evaluation, and continuous integration.

## Features

- Sigma detection rule management
- YAML-based detection rules
- Automated Sigma rule validation
- Security event analysis
- Positive and negative detection testing
- Automated test execution using pytest
- Detection reports in JSON format
- GitHub Actions CI/CD integration

## Technology Stack

| Technology | Purpose |
|---|---|
| Python 3.11 | Core programming language |
| PyYAML | YAML file processing |
| pySigma | Sigma rule parsing and validation |
| Sigma CLI | Sigma command-line tooling |
| pytest | Automated testing |
| Git | Version control |
| GitHub Actions | Continuous integration |

## Project Structure

```text
DETECTFLOW/
├── rules/
├── tests/
├── test-data/
├── scripts/
├── reports/
├── docs/
├── .github/
│   └── workflows/
├── requirements.txt
├── .gitignore
└── README.md
```

## Installation

### 1. Clone the repository

```bash
git clone YOUR_REPOSITORY_URL
cd DETECTFLOW
```

### 2. Create a virtual environment

```bash
python -m venv .venv
```

### 3. Activate the environment

Windows PowerShell:

```powershell
.\.venv\Scripts\Activate.ps1
```

### 4. Install dependencies

```bash
python -m pip install -r requirements.txt
```

## Execution

The detection engine and validation scripts will be documented here as they are implemented.

## Testing

Automated tests will be executed using:

```bash
python -m pytest -v
```

## Project Status

**Development stage:** Initial development

DETECTFLOW is currently under development. Features and documentation will be updated as implementation progresses.

## Disclaimer

This project is intended for educational, defensive cybersecurity research and authorized security testing only.