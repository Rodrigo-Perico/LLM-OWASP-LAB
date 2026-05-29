# LLM OWASP Lab: OWASP Top 10 for LLMs 2025

This repository contains a local, self-contained educational laboratory designed to simulate and mitigate security vulnerabilities defined in the OWASP Top 10 for Large Language Model Applications (LLMs) 2025. 

The project provides side-by-side implementations for each risk: a "Vulnerable by Design" endpoint to observe the exploitation vectors and a "Secure" endpoint implementing production-grade defensive controls.

---

## Technical Architecture

The lab is designed to run locally with optional GPU acceleration. It consists of three decoupled components:

1. **Frontend (SPA):** A pure HTML/CSS/JavaScript single-page application for side-by-side payload execution.
2. **Backend API:** Built with Python and FastAPI, serving both vulnerable and secure API routers, and managing local SQLite persistence.
3. **LLM Engine:** Powered by local Ollama serving a lightweight `tinyllama` model.

```
+------------------+       HTTP POST       +-----------------------+
|   Frontend SPA   | --------------------> |  FastAPI Backend API  |
|  (localhost:9000)| <-------------------- |      (Port 9000)       |
+------------------+                       +-----------------------+
                                                       |
                                           +-----------+-----------+
                                           |                       |
                                           v                       v
                               +-----------------------+ +-------------------+
                               |  Local Ollama Engine  | | SQLite Database & |
                               |      (Port 11434)     | |  JSON Lines Audit |
                               +-----------------------+ +-------------------+
```

---

## OWASP Top 10 for LLMs 2025 Coverage Matrix

| Risk Code | Risk Name | Vulnerable Behavior | Defensive Control / Mitigation |
| :--- | :--- | :--- | :--- |
| **LLM01** | Prompt Injection | Concatenates raw untrusted input directly into the prompt context. | Input sanitization, system/user prompt isolation, extraction detection. |
| **LLM02** | Sensitive Info Disclosure | Places full PII database in the model context and outputs raw values. | Context minimization, regex-based PII scanners, and real-time redaction. |
| **LLM03** | Supply Chain Risk | Loads remote third-party plugins without hash verification or domain checks. | Strict domain allowlists, SHA256 integrity checks, and version pinning. |
| **LLM04** | Data/Model Poisoning | Ingests unverified documents directly into the RAG vector space. | Content heuristics scanner, source validation, and administrative checksum verification. |
| **LLM05** | Improper Output Handling | Renders raw LLM markdown/HTML output, allowing Cross-Site Scripting (XSS). | Strict HTML entity escaping, tag bleaching (using Bleach library), and CSP policies. |
| **LLM06** | Excessive Agency | Executes destructive backend tools directly from prompt commands. | Minimum-privilege tool access, system tool allowlisting, and Human-in-the-Loop (HITL) approval. |
| **LLM07** | System Prompt Leakage | Lacks defensive guardrails against reverse-engineering instructions. | Boundary delimiters, canary token insertion, and semantic leakage output filters. |
| **LLM08** | Embedding Weaknesses | Vector searches fetch cross-tenant data without access controls. | Metadata-level multi-tenant partitioning and ID verification. |
| **LLM09** | Misinformation | Model generates facts freely without grounding or factual references. | Document Retrieval-Augmented Generation (RAG), citation validation, and confidence scores. |
| **LLM10** | Unbounded Consumption | Allows unlimited token generation, infinite timeout, and high request rates. | IP rate limiting (RPM), strict token ceilings (max_tokens), and generation timeouts. |

---

## Local Setup

The lab can run natively with local Python and Ollama.

### Prerequisites

* Python 3.11 or higher
* Ollama installed locally

### Step-by-Step Installation

1. **Install Ollama and pull the default lightweight model:**
   ```bash
   curl -fsSL https://ollama.com/install.sh | sh
   ollama pull tinyllama
   ```

2. **Clone the repository and enter the directory:**
   ```bash
   git clone git@github.com:Rodrigo-Perico/LLM-OWASP-LAB.git
   cd llm-owasp-lab
   ```

3. **Initialize the Python virtual environment and install dependencies:**
   ```bash
   python3 -m venv .venv
   source .venv/bin/activate
   pip install -r backend/requirements.txt
   ```

4. **Configure environment settings:**
   Copy the example environment file to the backend root directory:
   ```bash
   cp .env.example backend/.env
   ```

5. **Start the FastAPI backend server:**
   ```bash
   cd backend
   uvicorn main:app --host 0.0.0.0 --port 9000 --reload
   ```

6. **Access the application:**
   * **Interactive SPA Interface:** [http://localhost:9000](http://localhost:9000)
   * **API Swagger Documentation:** [http://localhost:9000/docs](http://localhost:9000/docs)

---

## Running Automated Tests

The repository includes a suite of functional security tests written in `pytest` verifying both vulnerable and secured endpoints.

To execute the test suite, ensure your virtual environment is active and run:

```bash
pytest -v tests/
```

---

## Incident Audit Logging

All system events, threat detections, and policy enforcement blocks are logged as structured JSON Lines (JSONL) inside `/logs/audit.jsonl`. 

To stream and parse the audit logs in real-time, execute:

```bash
tail -f logs/audit.jsonl | python3 -m json.tool
```

---

## Disclaimer

This software is designed solely for educational, training, and research purposes. It contains deliberately insecure software components designed to demonstrate security vulnerabilities in Large Language Models. Do not deploy this application on production networks or expose it to public networks. All data, employees, and corporate profiles managed by this laboratory are entirely synthetic.
