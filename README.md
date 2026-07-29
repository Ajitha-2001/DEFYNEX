<<<<<<< HEAD
# 🛡️ Defynex — AI Security Analyst

<div align="center">

**An AI-powered Security Operations Platform for Intelligent Threat Detection, Incident Investigation, and SOC Automation**

*Transform raw security telemetry into actionable intelligence with AI-driven analysis, MITRE ATT&CK mapping, IOC enrichment, and automated incident reporting.*

![Python](https://img.shields.io/badge/Python-3.11+-3776AB?style=for-the-badge&logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-009688?style=for-the-badge&logo=fastapi&logoColor=white)
![React](https://img.shields.io/badge/React-20232A?style=for-the-badge&logo=react&logoColor=61DAFB)
![SQLite](https://img.shields.io/badge/SQLite-003B57?style=for-the-badge&logo=sqlite&logoColor=white)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE-ATT%26CK-red?style=for-the-badge)

</div>

---

## 🚀 Overview

**Defynex** is an AI-powered Security Analyst platform designed to help SOC analysts investigate security incidents faster and more accurately.

The platform ingests Windows Event Logs and Sysmon telemetry, correlates security events into meaningful alerts, maps attacks to the MITRE ATT&CK framework, analyzes Indicators of Compromise (IOCs), and generates AI-powered investigation summaries and professional incident reports.

Unlike traditional SIEM dashboards that only display alerts, **Defynex explains what happened, why it happened, and what analysts should do next.**

---

# Platform Architecture

```
Defynex
│
├── Log Ingestion & Detection Engine
├── AI Investigation Engine
├── MITRE ATT&CK Mapper
├── IOC / URL / Hash Intelligence
├── AI Security Analyst
├── Incident Report Generator
└── Security Operations Dashboard
```

---

# ✨ Features

### 🔍 Intelligent Log Analysis

- Windows Event Log ingestion
- Sysmon JSONL parsing
- Event correlation
- Severity classification
- Alert prioritization

---

### 🤖 AI Security Analyst

- AI-generated incident explanations
- Attack timeline reconstruction
- Root cause analysis
- Recommended remediation
- Context-aware investigations

---

### 🛡️ MITRE ATT&CK Mapping

Automatically identifies

- Tactics
- Techniques
- Attack stages

for every detected incident.

---

### 🌐 Threat Intelligence

Analyze

- IP Addresses
- URLs
- Domains
- File Hashes

using

- IOC enrichment
- Typosquatting detection
- Suspicious domain detection
- Local threat intelligence
- Risk scoring

---

### 📄 Automated Incident Reports

Generate professional reports including

- Executive Summary
- Timeline
- MITRE ATT&CK Techniques
- Indicators of Compromise
- Root Cause Analysis
- Recommended Actions

---

### 💬 AI Chat Assistant

Ask questions such as

- Why is this alert Critical?
- Explain this attack.
- What does T1003 mean?
- What should I investigate next?

---

# 🏗 Technology Stack

| Layer | Technology |
|--------|------------|
| Backend | Python + FastAPI |
| Frontend | React + TailwindCSS |
| Database | SQLite (PostgreSQL Ready) |
| AI Engine | Groq / Claude (Template Fallback) |
| Detection Engine | Custom Windows Event Log Rules |
| Threat Intelligence | Local IOC Database + VirusTotal (Optional) |
| Deployment | Docker & Docker Compose |

---

# ⚡ Quick Start

## Backend

```bash
cd backend

python -m venv venv

# Windows
venv\Scripts\activate

pip install -r requirements.txt

python seed_data.py

uvicorn app.main:app --reload --port 8000
```

---

## Frontend

```bash
cd frontend

python -m http.server 3000
```

Open

```
http://localhost:3000
```

Backend

```
http://localhost:8000
```

---

# 🐳 Docker

```bash
docker compose up --build
```

Load demo data

```bash
docker compose exec backend python seed_data.py
```

---

# 🔑 AI Configuration

To enable live AI responses, configure your API key.

Example

```bash
export GROQ_API_KEY=your_api_key
```

or

```bash
export ANTHROPIC_API_KEY=your_api_key
```

Without an API key, Defynex automatically uses an offline template engine so every feature remains fully functional.

---

# 📡 REST API

Interactive API Documentation

```
http://localhost:8000/docs
```

| Method | Endpoint | Description |
|----------|-------------------------------|-----------------------------|
| GET | /api/alerts | Retrieve Alerts |
| GET | /api/alerts/summary | Dashboard Summary |
| GET | /api/alerts/{id} | Alert Details |
| PATCH | /api/alerts/{id}/status | Update Alert Status |
| POST | /api/alerts/{id}/investigate | AI Investigation |
| POST | /api/alerts/{id}/report | Generate Report |
| POST | /api/alerts/ingest-logs | Upload Security Logs |
| POST | /api/ioc/analyze | IOC Analysis |
| POST | /api/chat | Chat with Defynex AI |

---

# 📂 Sample Dataset

The project includes realistic Windows Event Log and Sysmon datasets demonstrating

- Encoded PowerShell execution
- Defender tampering
- Credential dumping
- Command & Control communication
- Brute-force authentication
- Normal baseline activity

These datasets allow Defynex to demonstrate the complete incident investigation workflow without requiring a production environment.

---

# 🎯 Current Capabilities

✅ Windows Event Log Analysis

✅ Sysmon Detection Rules

✅ Event Correlation

✅ MITRE ATT&CK Mapping

✅ IOC Intelligence

✅ AI Incident Investigation

✅ AI Chat Assistant

✅ Timeline Reconstruction

✅ Automated Incident Reports

✅ Security Dashboard

---

# 🚀 Future Roadmap

- Sigma Rule Support
- Suricata Integration
- Zeek Integration
- Winlogbeat Integration
- Real-Time Log Streaming
- Multi-Tenant Support
- Role-Based Access Control (RBAC)
- Threat Hunting Workspace
- SOAR Playbooks
- PostgreSQL Support
- ElasticSearch Integration
- Live Threat Intelligence Feeds

---

# 👨‍💻 Developed By

**Ajitha Kularathne**

Security Engineer • AI Security Researcher • SOC Analyst

Building intelligent security platforms powered by Artificial Intelligence.

---

## ⭐ Defynex

> **Every alert explained. Every incident investigated.**
=======
# DEFYNEX
AI-powered Security Operations Platform for intelligent threat detection, incident investigation, MITRE ATT&amp;CK mapping, and automated incident response.
>>>>>>> 10b3b2b28607e7cb780c74a810b8e22c16c5e152
