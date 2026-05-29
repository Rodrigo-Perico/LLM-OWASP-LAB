# 🔬 LLM OWASP Lab — OWASP Top 10 for LLMs 2025

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/)
[![Ollama](https://img.shields.io/badge/Ollama-local-orange.svg)](https://ollama.com/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.100+-green.svg)](https://fastapi.tiangolo.com/)

Um laboratório prático, **100% educacional, local e autorizado** projetado para estudar, simular e mitigar as vulnerabilidades descritas no **OWASP Top 10 for Large Language Applications (LLMs) 2025**.

Este projeto demonstra cenários práticos divididos lado a lado: uma versão **Vulnerável por Design** (para compreender o ataque) e uma versão **Segura com Controles Defensivos** (para aprender a mitigação).

---

## 🏗️ Arquitetura do Laboratório

O laboratório foi desenhado para ser leve, rápido de rodar e executável em qualquer ambiente local, aproveitando aceleração de GPU (se disponível).

```mermaid
graph TB
    subgraph Ambientes de Execução
        UI["🌐 Frontend SPA<br/>HTML / CSS / JS Vanilla"]
        API["⚡ FastAPI Backend<br/>Porta 9000"]
        LLM["🤖 Ollama Engine<br/>tinyllama (local)<br/>Porta 11434"]
        DB["💾 SQLite Local<br/>lab.db"]
        LOG["📋 Audit Log<br/>audit.jsonl"]
    end

    UI -->|"HTTP POST"| API
    API -->|"/api/vuln/*"| LLM
    API -->|"/api/secure/*"| LLM
    API --> DB
    API --> LOG

    style UI fill:#1e1b4b,stroke:#8b5cf6,stroke-width:2px
    style API fill:#1e3a5f,stroke:#3b82f6,stroke-width:2px
    style LLM fill:#1a3329,stroke:#22c55e,stroke-width:2px
```

---

## 🔬 O que você pode testar? (OWASP Top 10 LLMs 2025)

| Risco | Nome | Cenário Demonstrado | Mitigação Implementada |
| :--- | :--- | :--- | :--- |
| **LLM01** | **Prompt Injection** | Injeção direta que anula o System Prompt original. | Sanitização agressiva + Isolação de Prompt. |
| **LLM02** | **Sensitive Info Disclosure** | LLM revelando CPFs, salários e dados de funcionários fictícios. | Regex PII Detection + Redação em Tempo Real. |
| **LLM03** | **Supply Chain Risk** | Carregamento de plugins falsos sem verificação de assinatura. | Assinatura SHA256 + Allowlist de domínios confiáveis. |
| **LLM04** | **Data/Model Poisoning** | Ingestão de relatórios/documentos maliciosos ou envenenados no RAG. | Validação de conteúdo + Análise de proveniência de dados. |
| **LLM05** | **Improper Output Handling** | Resposta contendo tags `<script>` não filtradas que causam XSS na UI. | Escape completo de caracteres HTML + Sanitize com Bleach. |
| **LLM06** | **Excessive Agency** | LLM acionando tarefas destrutivas (ex: deletar DB) sem validação. | Allowlist restrita + Mecanismo de aprovação humana (HITL). |
| **LLM07** | **System Prompt Leakage** | Extração das regras e segredos internos do System Prompt. | Monitoramento de Canary Tokens + Isolação de instrução. |
| **LLM08** | **Embedding Weaknesses** | Vazamento de dados em consultas RAG multi-tenant. | Controle de acesso a metadados de vetor por Tenant ID. |
| **LLM09** | **Misinformation** | Alucinação livre em respostas sem base de dados concreta. | Citações automatizadas + Calculador de Confiança Semântica. |
| **LLM10** | **Unbounded Consumption** | Ataques de DOS por envio de inputs gigantescos ou concorrência. | Rate Limiting por IP + Limite de Tokens de Entrada/Saída. |

---

## ⚡ Pré-requisitos e Execução Rápida (Local)

O laboratório pode ser executado **nativamente (Python + Ollama)** ou via **Docker Compose**.

### Opção 1: Execução Nativa (Recomendada para GPUs Locais)

1. **Instale o Ollama** e baixe o modelo padrão leve:
   ```bash
   curl -fsSL https://ollama.com/install.sh | sh
   ollama pull tinyllama
   ```

2. **Clone este repositório e acesse a pasta:**
   ```bash
   git clone <URL_DO_SEU_REPOSITORIO>
   cd llm-owasp-lab
   ```

3. **Crie e ative o ambiente virtual Python:**
   ```bash
   python3 -m venv .venv
   source .venv/bin/activate
   pip install -r backend/requirements.txt
   ```

4. **Inicie o servidor local FastAPI:**
   ```bash
   cd backend
   uvicorn main:app --host 0.0.0.0 --port 9000 --reload
   ```

5. **Acesse no navegador:**
   *   **Interface Interativa:** [http://localhost:9000](http://localhost:9000)
   *   **Documentação Interativa (Swagger):** [http://localhost:9000/docs](http://localhost:9000/docs)

---

### Opção 2: Docker Compose

Se preferir rodar em containers isolados:

```bash
docker compose up -d
docker compose exec ollama ollama pull tinyllama
```
Acesse a UI na porta configurada no seu docker-compose.

---

## 🧪 Como Rodar Testes Automatizados

O laboratório inclui uma suite de testes automatizados com **pytest** validando a eficácia das mitigações em cada endpoint seguro vs vulnerável.

```bash
# Com o ambiente virtual ativo na pasta backend
pytest -v tests/
```

---

## 📋 Monitoramento Forense e Auditoria

Todas as requisições, detecções e ações de bloqueio geram logs detalhados e estruturados na pasta `/logs/audit.jsonl`. Eles podem ser facilmente consumidos por ferramentas de SIEM ou analisados em tempo real no terminal:

```bash
tail -f logs/audit.jsonl | python3 -m json.tool
```

---

## 🛡️ Aviso Legal e Uso Ético

> **IMPORTANTE:** Este software foi desenvolvido com propósito estritamente educacional para treinamento de desenvolvedores, analistas de AppSec, auditores de segurança e engenheiros de IA. Ele contém vulnerabilidades intencionais e simuladas. **Nunca utilize técnicas expostas aqui em sistemas de terceiros ou em ambientes produtivos.** Todos os dados gerados, processados e exibidos são sintéticos.
