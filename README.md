# Windows Security Monitoring

A Python-based security monitoring tool for analyzing Windows events, generating alerts, extracting indicators of compromise (IOCs), and mapping findings to MITRE ATT&CK.

## Overview

Developed as an academic cybersecurity project between May and June 2026, Mini-SOC explores how Windows event data can support security monitoring and incident investigation.

The project brings together event analysis and an interactive Streamlit interface to help users review findings and investigate suspicious activity.

## Features

- Analysis of Windows security events.
- Alert generation based on detection logic.
- Extraction of indicators of compromise.
- Mapping of relevant findings to MITRE ATT&CK.
- Interactive visualization and exploration of results.

## Technology Stack

| Technology | Purpose |
|------------|---------|
| Python | Event processing and detection logic |
| PowerShell | Windows data collection and supporting scripts |
| Windows Event Logs | Security event source |
| Microsoft Defender | Security telemetry |
| Pandas | Data processing and analysis |
| Streamlit | Interactive dashboard |

## Analysis Workflow

1. Collect or import Windows event data.
2. Process and structure the available records.
3. Analyze events using detection logic.
4. Generate alerts and extract relevant indicators.
5. Associate findings with MITRE ATT&CK techniques where applicable.
6. Review results through the dashboard.

## Project Scope

Mini-SOC is an educational project for practicing detection engineering and security analysis. It is not a replacement for a production SIEM or a full incident response platform.

Detection coverage depends on the available telemetry and implemented rules. Findings require analyst review, and a MITRE ATT&CK mapping does not by itself confirm malicious activity.

## Skills Demonstrated

- Windows event analysis
- Security alerting
- IOC extraction
- MITRE ATT&CK mapping
- Python scripting
- Data processing
- Security dashboard development

## Responsible Use

Use this project only with systems and datasets you are authorized to analyze. Remove sensitive information from logs before sharing them publicly.

## Author

**Hanin Laatiri**  
Cybersecurity Engineering Student — École Polytechnique de Sousse

- [GitHub](https://github.com/haninlatiri)
- [LinkedIn](https://www.linkedin.com/in/hanin-laatiri-2107b3257)
