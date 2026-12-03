
# DETECTFLOW — System Architecture

## 1. Overview

DETECTFLOW is a Detection-as-Code pipeline that validates and evaluates Sigma-based detection rules against structured security events.

The system is divided into six main stages:

1. Rule management
2. Rule validation
3. Event ingestion
4. Detection execution
5. Metrics calculation
6. Report generation

## 2. Architecture Diagram

```mermaid
flowchart TD
    A["Sigma Rules<br/>rules/*.yml"] --> B["Rule Validation<br/>validate_rules.py"]
    C["Security Events<br/>events.jsonl"] --> D["Event Loader<br/>run_detection.py"]

    B --> E["Multi-Rule Detection Engine"]
    D --> E

    E --> F["Rule Matching"]
    F --> G["Detection Metrics"]
    G --> H["Event-Level Summary"]
    H --> I["JSON Report Generator"]
    I --> J["detection_report.json"]

    K["pytest Test Suite"] --> L["Automated Testing"]
    M["GitHub Actions"] --> L
    L --> B
    L --> E
    L --> I
```

## 3. Component Description

### 3.1 Rule Management

Location:

```text
rules/
```

Stores YAML-based Sigma detection rules.

Current rules:

- suspicious_powershell.yml
- suspicious_powershell_download.yml

### 3.2 Rule Validation

File:

```text
scripts/validate_rules.py
```

Responsibilities:

- Discover Sigma YAML files.
- Parse rules using pySigma.
- Identify invalid rule definitions.
- Display validation results.

### 3.3 Event Ingestion

Input:

```text
test-data/events.jsonl
```

The event loader reads JSON Lines data and converts each valid line into a Python dictionary.

Each event contains an event identifier and an expected list of detection rule filenames.

### 3.4 Detection Engine

File:

```text
scripts/run_detection.py
```

Responsibilities:

- Discover available rules.
- Load security events.
- Evaluate every rule against every event.
- Identify matching events.
- Compare actual detections with expected detections.

### 3.5 Metrics Calculation

The engine calculates:

- Accuracy
- Precision
- Recall
- True Positives
- False Positives
- True Negatives
- False Negatives

Metrics are calculated separately for each rule and across all rule-event evaluations.

### 3.6 Report Generation

Output:

```text
reports/detection_report.json
```

The report contains:

- Project metadata
- Execution timestamp
- Overall pipeline summary
- Event-level summaries
- Individual rule results
- Detection metrics

## 4. Execution Workflow

The normal execution sequence is:

```text
Start
  |
  v
Discover Sigma Rules
  |
  v
Load Security Events
  |
  v
Validate Expected Rule Labels
  |
  v
Execute Each Rule Against Each Event
  |
  v
Calculate Detection Metrics
  |
  v
Generate Event-Level Summaries
  |
  v
Generate JSON Report
  |
  v
Complete
```

## 5. Testing and CI Integration

The automated test suite is located in:

```text
tests/
```

It verifies detection matching, event loading, metric calculations, rule discovery, and Sigma validation.

GitHub Actions executes the automated pipeline when changes are pushed to the main branch or a pull request targets main.

Workflow:

```text
.github/workflows/detection-ci.yml
```

## 6. Technology Architecture

| Layer | Technology |
|---|---|
| Detection rules | Sigma YAML |
| Rule parsing | pySigma |
| Event format | JSONL |
| Processing | Python |
| Metrics | Python |
| Report format | JSON |
| Testing | pytest |
| CI/CD | GitHub Actions |
| Version control | Git and GitHub |

## 7. Design Limitations

The current implementation is an educational MVP.

The custom detection engine supports a limited subset of Sigma syntax. It does not provide complete Sigma specification compatibility.

The input events are synthetic and do not represent live endpoint telemetry.

The reported metrics measure performance against the supplied labelled dataset, not real-world detection effectiveness.

## 8. Future Architecture Improvements

Possible extensions:

- Windows Event Log ingestion
- Sysmon integration
- Full Sigma condition support
- SIEM integration
- Additional detection rule libraries
- HTML reporting dashboard
- Threat intelligence enrichment
