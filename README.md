# ROZA: Advanced Email Forensics & Phishing Analyzer

Developed by **Ahmed Esmail (7aboesmail)**  
*Enterprise-Grade, Modular Email Analysis Core for SOC Analysts & Security Researchers.*

---

## Overview

**ROZA** is a powerful, enterprise-ready Python framework designed to automate the triage and deep investigation of suspicious `.eml` files. Built with a robust modular architecture, ROZA cross-examines email metadata, analyzes routing integrity, checks formatting deceptions, and enriches findings using real-time open-source threat intelligence (OSINT).

---

## Architecture & Design Patterns

The tool is strictly developed using standard clean architecture principles, breaking the forensic workflow into standalone, maintainable subsystems:

*   **`header_parser.py`**: Extracts essential cryptographic and administrative tags, checks alignment matrices, and maps network tracking routes.
*   **`body_parser.py`**: Decodes multi-part raw payloads, inspects visual HTML deceptions, and filters neutralized indicators.
*   **`attachment_analyzer.py`**: Inspects file byte streams, computes hashes, and detects double extensions or type spoofing via magic signatures.
*   **`score_engine.py`**: A logical risk compiler that processes security indicators through a threat-weight engine to produce an objective evaluation score.
*   **`roza.py`**: The central application core that orchestrates execution, interacts with endpoints, and generates the final terminal layout.

---

## Key Technical Specifications

### 1. Authentication Domain Alignment
- Validates **SPF alignment** by checking if the RFC5322 `From` header matching domain aligns properly with the envelope `Return-Path` address.
- Detects sophisticated infrastructure spoofing anomalies within the `Message-ID` domain structure (e.g., mail masquerading over free open relays).

### 2. Deep Visual & HTML Inspection
- Scans message structures for advanced evasion tactics like **Zero-Font attacks**, hidden tags (`display:none`), and text-to-background color matching styles designed to bypass secure email gateways (SEGs).

### 3. Safe Threat Enrichment & Defanging
- Automatically extracts URLs and sanitizes them using standard protective techniques (converting protocols to `hxxp[s]` and isolating domain elements with brackets `[.]`) to safeguard analysts from accidental interactions.
- Seamlessly maps historical analysis trends using full integration with the **VirusTotal v3 Public API**.

### 4. Hop Timeline & Clock-Drift Analysis
- Tracks parsing sequences across historical relay relays (`Received:`), identifying internal originating nodes and flagging time-travel logic errors (non-monotonic timestamps).

---

## Installation & Technical Requirements

Ensure you are inside your virtual environment, then execute the following:

```bash
# Clone or enter the project repository
cd ~/ROZA

# Activate the isolated virtual environment
source venv/bin/activate

# Install the verified dependencies
pip install -r requirements.txt
