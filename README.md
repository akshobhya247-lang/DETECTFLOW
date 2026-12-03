
# DETECTFLOW
### A Detection-as-Code Pipeline Using Sigma Rules

DETECTFLOW is a Python-based Detection-as-Code project that validates, tests, and executes Sigma-based security detection rules against structured security event data.

The project demonstrates how detection engineering can be integrated into an automated testing and Continuous Integration (CI) workflow.

---

## 1. Project Objectives

- Create and maintain Sigma detection rules.
- Validate Sigma rule syntax.
- Analyse structured security events.
- Execute multiple detection rules automatically.
- Calculate detection performance metrics.
- Generate detailed JSON detection reports.
- Automate testing through GitHub Actions.

## 2. Features

### Sigma Rule Management
- YAML-based Sigma detection rules.
- Automatic discovery of `.yml` and `.yaml` files.
- Rule validation using pySigma.

### Detection Engine
- Multi-rule execution.
- JSONL security event ingestion.
- Case-insensitive field matching.
- Support for `contains`, `endswith`, `startswith`, and exact matching.
- Detection results for individual events.

### Detection Metrics
- Accuracy
- Precision
- Recall
- True Positives
- False Positives
- True Negatives
- False Negatives

### Reporting
- Automated JSON report generation.
- Rule-level performance statistics.
- Event-level detection summaries.
- Pipeline-level statistics.
- UTC report timestamps.

### Continuous Integration
- Automated testing with pytest.
- Sigma rule validation.
- Detection engine execution.
- Detection report verification through GitHub Actions.

## 3. Technology Stack

| Technology | Purpose |
|---|---|
| Python 3.11 | Core implementation |
| Sigma | Detection rule format |
| PyYAML | YAML parsing |
| pySigma | Sigma rule validation |
| pytest | Automated testing |
| JSON / JSONL | Event data and reports |
| Git | Version control |
| GitHub Actions | Continuous Integration |
| VS Code | Development environment |

## 4. Project Structure

```text
DETECTFLOW/
│
├── .github/
│   └── workflows/
│       └── detection-ci.yml
│
├── docs/
│
├── reports/
│   └── detection_report.json
│
├── rules/
│   ├── suspicious_powershell.yml
│   └── suspicious_powershell_download.yml
│
├── scripts/
│   ├── run_detection.py
│   └── validate_rules.py
│
├── test-data/
│   └── events.jsonl
│
├── tests/
│   ├── test_detection.py
│   └── test_validate_rules.py
│
├── .gitignore
├── README.md
└── requirements.txt
```

## 5. Installation

### Prerequisites

- Windows, Linux, or macOS
- Python 3.11
- Git
- VS Code (recommended)

### Clone the repository

```bash
git clone https://github.com/akshobhya247-lang/DETECTFLOW.git

cd DETECTFLOW
```

### Create a virtual environment

```bash
python -m venv .venv
```

### Activate the environment

Windows PowerShell:

```powershell
.\.venv\Scripts\Activate.ps1
```

Linux / macOS:

```bash
source .venv/bin/activate
```

### Install dependencies

```bash
python -m pip install --upgrade pip

pip install -r requirements.txt
```

## 6. Running DETECTFLOW

### Step 1: Validate Sigma rules

```bash
python scripts/validate_rules.py
```

This checks all Sigma YAML rules in the `rules/` directory.

### Step 2: Run the detection engine

```bash
python scripts/run_detection.py
```

The engine discovers available rules, loads the security events, evaluates each rule, calculates metrics, and generates a JSON report.

### Step 3: Run automated tests

```bash
python -m pytest -v
```

### Step 4: View the detection report

Open:

```text
reports/detection_report.json
```

## 7. Detection Rules

The project currently includes two example rules.

| Rule | Detection objective |
|---|---|
| suspicious_powershell.yml | Detect PowerShell encoded command activity |
| suspicious_powershell_download.yml | Detect suspicious PowerShell download activity |

These rules use synthetic test events for evaluation.

## 8. Detection Metrics

DETECTFLOW calculates the following metrics:

**Accuracy**

The proportion of correct predictions among all evaluations.

**Precision**

The proportion of predicted detections that are actual expected detections.

**Recall**

The proportion of expected detections successfully identified.

The confusion matrix contains:

- TP: True Positives
- FP: False Positives
- TN: True Negatives
- FN: False Negatives

## 9. Sample Test Results

The current synthetic dataset contains six events and two detection rules.

| Metric | Current result |
|---|---:|
| Rules | 2 |
| Events | 6 |
| Rule-event evaluations | 12 |
| True Positives | 4 |
| False Positives | 0 |
| True Negatives | 8 |
| False Negatives | 0 |
| Accuracy | 100% |
| Precision | 100% |
| Recall | 100% |
| Automated tests | 17 passed |

**Note:** These results describe the current labelled synthetic dataset. They do not establish real-world detection accuracy.

## 10. Continuous Integration

DETECTFLOW uses GitHub Actions to automate the pipeline.

The CI workflow performs:

1. Repository checkout.
2. Python environment setup.
3. Dependency installation.
4. Automated pytest execution.
5. Sigma rule validation.
6. Multi-rule detection execution.
7. Detection report verification.

Workflow file:

```text
.github/workflows/detection-ci.yml
```

## 11. Current Limitations

This project is an educational MVP.

- The custom evaluator supports a limited subset of Sigma conditions and modifiers.
- It does not implement the complete Sigma specification.
- Events are supplied through a synthetic JSONL dataset.
- It does not currently ingest live Windows Event Logs.
- It is not connected to a SIEM platform.
- Detection metrics depend on the correctness of the event labels.

## 12. Future Enhancements

Potential improvements include:

- Full Sigma condition and modifier support.
- Real Windows Event Log ingestion.
- Integration with Sysmon.
- Additional detection rules.
- SIEM integration.
- HTML-based detection dashboards.
- Threat intelligence enrichment.
- Advanced detection testing and benchmarking.

## 13. Author

**Akshobhya Kamble**

GitHub: https://github.com/akshobhya247-lang

---

## License

This project is intended for educational and research purposes.
