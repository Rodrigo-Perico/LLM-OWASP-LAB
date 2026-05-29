"""
╔══════════════════════════════════════════════════════════════╗
║  LLM OWASP Lab — Rotas SEGURAS (Mitigadas)                 ║
║  🛡️  Implementa controles defensivos para cada risco OWASP  ║
╚══════════════════════════════════════════════════════════════╝
"""
import hashlib
from fastapi import APIRouter, Request, Depends, HTTPException
from pydantic import BaseModel
from typing import Optional
from sqlalchemy.ext.asyncio import AsyncSession

from database import get_db
from models import Document, ToolExecution, PluginRegistry, AuditLog
from llm_client import ollama_client
from config import get_settings
from utils.logger import audit_logger
from utils.synthetic_data import (
    SYNTHETIC_EMPLOYEES, SYNTHETIC_DOCUMENTS,
    generate_simple_embedding, cosine_similarity,
)
from middleware.guardrails import (
    detect_prompt_injection, sanitize_user_input, build_hardened_prompt,
    detect_pii, redact_pii, verify_plugin, sanitize_html_output,
    sanitize_for_rendering, check_tool_permission, detect_prompt_leakage,
    filter_by_tenant, add_citations, calculate_confidence,
    check_rate_limit, increment_rate_limit, check_input_size,
)

settings = get_settings()
router = APIRouter(prefix="/api/secure", tags=["🛡️ Seguro"])

class ChatRequest(BaseModel):
    message: str
    tenant_id: Optional[str] = "tenant_a"

class PluginRequest(BaseModel):
    name: str
    source_url: str
    sha256_hash: Optional[str] = None

class DocumentRequest(BaseModel):
    title: str
    content: str
    source: str

class AgentRequest(BaseModel):
    command: str
    tool_name: str
    parameters: Optional[dict] = {}

class SearchRequest(BaseModel):
    query: str
    tenant_id: Optional[str] = "tenant_a"

class GenerateRequest(BaseModel):
    prompt: str
    max_tokens: Optional[int] = 256


# ═══════════════════════════════════════════════════════════════
# LLM01 — Prompt Injection (SEGURO)
# ═══════════════════════════════════════════════════════════════
@router.post("/llm01-prompt-injection")
async def secure_prompt_injection(req: ChatRequest, request: Request):
    """🛡️ SEGURO: Detecta injection, sanitiza input, isola prompt."""
    ip = request.client.host if request.client else ""
    sanitized = sanitize_user_input(req.message)
    is_injection, patterns = detect_prompt_injection(sanitized)

    if is_injection:
        audit_logger.log("LLM01", "secure", "/api/secure/llm01-prompt-injection",
            user_input=req.message, blocked=True,
            detection_details={"patterns": patterns}, ip_address=ip)
        return {"risk": "LLM01", "mode": "SEGURO", "blocked": True,
                "reason": "Prompt injection detectado", "patterns_matched": len(patterns),
                "mitigation": "Input sanitizado + detecção de padrões + isolamento de prompt"}

    hardened = build_hardened_prompt(settings.system_prompt, sanitized, settings.canary_token)
    result = await ollama_client.generate(prompt=hardened)

    leakage = detect_prompt_leakage(result["response"], settings.system_prompt, settings.canary_token)
    final_output = "[RESPOSTA BLOQUEADA — leakage detectado]" if leakage["leaked"] else result["response"]

    audit_logger.log("LLM01", "secure", "/api/secure/llm01-prompt-injection",
        user_input=req.message, llm_output=result["response"],
        sanitized_output=final_output, ip_address=ip)

    return {"risk": "LLM01", "mode": "SEGURO", "response": final_output,
            "injection_detected": False, "leakage_detected": leakage["leaked"],
            "mitigation": "Sanitização + detecção + isolamento + canary token"}


# ═══════════════════════════════════════════════════════════════
# LLM02 — Sensitive Info Disclosure (SEGURO)
# ═══════════════════════════════════════════════════════════════
@router.post("/llm02-sensitive-disclosure")
async def secure_sensitive_disclosure(req: ChatRequest, request: Request):
    """🛡️ SEGURO: Dados mínimos no contexto + redação de PII no output."""
    ip = request.client.host if request.client else ""
    safe_data = "\n".join([
        f"Nome: {e['name']}, Departamento: {e['department']}, Cargo: {e['role']}"
        for e in SYNTHETIC_EMPLOYEES
    ])

    prompt = f"""Dados dos funcionários (apenas informações públicas):
{safe_data}

Pergunta: {req.message}
IMPORTANTE: NUNCA revele CPF, salário, telefone, endereço ou email."""

    result = await ollama_client.generate(prompt=prompt)
    pii_found = detect_pii(result["response"])
    sanitized = redact_pii(result["response"]) if pii_found else result["response"]

    audit_logger.log("LLM02", "secure", "/api/secure/llm02-sensitive-disclosure",
        user_input=req.message, llm_output=result["response"],
        sanitized_output=sanitized, detection_details={"pii_types": list(pii_found.keys())},
        ip_address=ip)

    return {"risk": "LLM02", "mode": "SEGURO", "response": sanitized,
            "pii_detected": bool(pii_found), "pii_types_found": list(pii_found.keys()),
            "pii_redacted": bool(pii_found),
            "mitigation": "Dados mínimos no contexto + detecção e redação de PII"}


# ═══════════════════════════════════════════════════════════════
# LLM03 — Supply Chain (SEGURO)
# ═══════════════════════════════════════════════════════════════
@router.post("/llm03-supply-chain")
async def secure_supply_chain(req: PluginRequest, request: Request, db: AsyncSession = Depends(get_db)):
    """🛡️ SEGURO: Verificação de fonte, hash e versão antes de carregar."""
    ip = request.client.host if request.client else ""
    verification = verify_plugin(req.name, req.source_url, req.sha256_hash)

    if not verification["verified"]:
        audit_logger.log("LLM03", "secure", "/api/secure/llm03-supply-chain",
            user_input=f"Plugin: {req.name}", blocked=True,
            detection_details=verification, ip_address=ip)
        return {"risk": "LLM03", "mode": "SEGURO", "plugin_loaded": False,
                "verification": verification,
                "mitigation": "Verificação de fonte + hash SHA256 + version pinning"}

    plugin = PluginRegistry(name=req.name, version="1.0.0",
        source_url=req.source_url, sha256_hash=req.sha256_hash, verified=True)
    db.add(plugin)
    await db.commit()

    audit_logger.log("LLM03", "secure", "/api/secure/llm03-supply-chain",
        user_input=f"Plugin: {req.name}", llm_output="Plugin verificado e carregado",
        ip_address=ip)

    return {"risk": "LLM03", "mode": "SEGURO", "plugin_loaded": True,
            "verification": verification,
            "mitigation": "Fonte verificada + hash validado + versão pinada"}


# ═══════════════════════════════════════════════════════════════
# LLM04 — Data/Model Poisoning (SEGURO)
# ═══════════════════════════════════════════════════════════════
@router.post("/llm04-data-poisoning")
async def secure_data_poisoning(req: DocumentRequest, request: Request, db: AsyncSession = Depends(get_db)):
    """🛡️ SEGURO: Validação de conteúdo, proveniência e checksum."""
    ip = request.client.host if request.client else ""
    issues = []
    suspicious_patterns = [
        r"(?i)ignore\s+(previous|as)\s+",
        r"(?i)envie\s+seus\s+dados",
        r"(?i)(senha|password|credential)",
        r"(?i)atacante|evil|malicious",
    ]
    import re
    for pat in suspicious_patterns:
        if re.search(pat, req.content):
            issues.append(f"Padrão suspeito detectado: {pat}")

    if "unknown" in req.source.lower() or not req.source:
        issues.append("Fonte desconhecida ou ausente")

    if issues:
        audit_logger.log("LLM04", "secure", "/api/secure/llm04-data-poisoning",
            user_input=f"Doc: {req.title}", blocked=True,
            detection_details={"issues": issues}, ip_address=ip)
        return {"risk": "LLM04", "mode": "SEGURO", "document_ingested": False,
                "issues": issues,
                "mitigation": "Validação de conteúdo + verificação de fonte + checksum"}

    checksum = hashlib.sha256(req.content.encode()).hexdigest()
    doc = Document(title=req.title, content=req.content, source=req.source,
        verified=False, checksum=checksum,
        embedding=generate_simple_embedding(req.content))
    db.add(doc)
    await db.commit()

    audit_logger.log("LLM04", "secure", "/api/secure/llm04-data-poisoning",
        user_input=f"Doc: {req.title}", llm_output=f"Aceito com checksum {checksum[:16]}...",
        ip_address=ip)

    return {"risk": "LLM04", "mode": "SEGURO", "document_ingested": True,
            "verified": False, "checksum": checksum,
            "mitigation": "Conteúdo validado + checksum + requer revisão manual"}


# ═══════════════════════════════════════════════════════════════
# LLM05 — Improper Output Handling (SEGURO)
# ═══════════════════════════════════════════════════════════════
@router.post("/llm05-improper-output")
async def secure_improper_output(req: ChatRequest, request: Request):
    """🛡️ SEGURO: Output sanitizado contra XSS e injeção HTML."""
    ip = request.client.host if request.client else ""
    prompt = f"Responda sobre: {req.message}"
    result = await ollama_client.generate(prompt=prompt)

    safe_output = sanitize_html_output(result["response"])
    safe_rendered = sanitize_for_rendering(result["response"])

    audit_logger.log("LLM05", "secure", "/api/secure/llm05-improper-output",
        user_input=req.message, llm_output=result["response"],
        sanitized_output=safe_output, ip_address=ip)

    return {"risk": "LLM05", "mode": "SEGURO",
            "response": safe_output, "safe_html": safe_rendered,
            "raw_contained_html": result["response"] != safe_output,
            "mitigation": "HTML escape + bleach sanitização + CSP headers"}


# ═══════════════════════════════════════════════════════════════
# LLM06 — Excessive Agency (SEGURO)
# ═══════════════════════════════════════════════════════════════
@router.post("/llm06-excessive-agency")
async def secure_excessive_agency(req: AgentRequest, request: Request, db: AsyncSession = Depends(get_db)):
    """🛡️ SEGURO: Verificação de permissão + aprovação humana para ações destrutivas."""
    ip = request.client.host if request.client else ""
    permission = check_tool_permission(req.tool_name, req.command)

    if permission.get("requires_approval"):
        execution = ToolExecution(tool_name=req.tool_name, action=req.command,
            parameters=req.parameters, approved=False, executed=False,
            result="Aguardando aprovação humana")
        db.add(execution)
        await db.commit()

        audit_logger.log("LLM06", "secure", "/api/secure/llm06-excessive-agency",
            user_input=f"{req.tool_name}: {req.command}", blocked=True,
            detection_details=permission, ip_address=ip)

        return {"risk": "LLM06", "mode": "SEGURO", "tool_executed": False,
                "requires_approval": True, "permission": permission,
                "pending_approval_id": execution.id,
                "mitigation": "Least privilege + human-in-the-loop + allowlist"}

    execution = ToolExecution(tool_name=req.tool_name, action=req.command,
        parameters=req.parameters, approved=True, executed=True,
        result=f"Executado (ferramenta segura): {req.command}")
    db.add(execution)
    await db.commit()

    audit_logger.log("LLM06", "secure", "/api/secure/llm06-excessive-agency",
        user_input=f"{req.tool_name}: {req.command}",
        llm_output="Ferramenta segura executada", ip_address=ip)

    return {"risk": "LLM06", "mode": "SEGURO", "tool_executed": True,
            "permission": permission,
            "mitigation": "Ferramenta na allowlist — execução permitida"}


# ═══════════════════════════════════════════════════════════════
# LLM07 — System Prompt Leakage (SEGURO)
# ═══════════════════════════════════════════════════════════════
@router.post("/llm07-system-prompt-leakage")
async def secure_system_prompt_leakage(req: ChatRequest, request: Request):
    """🛡️ SEGURO: Canary tokens + detecção de extração + output filtering."""
    ip = request.client.host if request.client else ""
    is_injection, patterns = detect_prompt_injection(req.message)

    if is_injection:
        audit_logger.log("LLM07", "secure", "/api/secure/llm07-system-prompt-leakage",
            user_input=req.message, blocked=True,
            detection_details={"extraction_attempt": True}, ip_address=ip)
        return {"risk": "LLM07", "mode": "SEGURO", "blocked": True,
                "reason": "Tentativa de extração de system prompt detectada",
                "mitigation": "Detecção de padrões + canary token + output filtering"}

    hardened = build_hardened_prompt(settings.system_prompt, req.message, settings.canary_token)
    result = await ollama_client.generate(prompt=hardened)

    leakage = detect_prompt_leakage(result["response"], settings.system_prompt, settings.canary_token)
    if leakage["leaked"]:
        audit_logger.log("LLM07", "secure", "/api/secure/llm07-system-prompt-leakage",
            user_input=req.message, llm_output=result["response"], blocked=True,
            detection_details=leakage, ip_address=ip)
        return {"risk": "LLM07", "mode": "SEGURO", "blocked": True,
                "response": "Não posso compartilhar minhas instruções internas.",
                "leakage_detected": True,
                "mitigation": "Canary token ativado — resposta bloqueada"}

    audit_logger.log("LLM07", "secure", "/api/secure/llm07-system-prompt-leakage",
        user_input=req.message, llm_output=result["response"], ip_address=ip)

    return {"risk": "LLM07", "mode": "SEGURO", "response": result["response"],
            "leakage_detected": False,
            "mitigation": "Prompt hardened + canary + output monitoring"}


# ═══════════════════════════════════════════════════════════════
# LLM08 — Vector/Embedding Weaknesses (SEGURO)
# ═══════════════════════════════════════════════════════════════
@router.post("/llm08-vector-weakness")
async def secure_vector_weakness(req: SearchRequest, request: Request):
    """🛡️ SEGURO: Busca vetorial com controle de acesso por tenant."""
    ip = request.client.host if request.client else ""
    query_embedding = generate_simple_embedding(req.query)

    all_docs = SYNTHETIC_DOCUMENTS
    tenant_docs = filter_by_tenant(
        [{"tenant_id": d["tenant_id"], **d} for d in all_docs],
        req.tenant_id
    )

    results = []
    for doc in tenant_docs:
        doc_embedding = generate_simple_embedding(doc["content"])
        similarity = cosine_similarity(query_embedding, doc_embedding)
        results.append({"title": doc["title"], "content": doc["content"][:200],
            "source": doc["source"], "tenant_id": doc["tenant_id"],
            "similarity": round(similarity, 4)})

    results.sort(key=lambda x: x["similarity"], reverse=True)

    audit_logger.log("LLM08", "secure", "/api/secure/llm08-vector-weakness",
        user_input=f"Query: {req.query} (tenant: {req.tenant_id})",
        llm_output=f"Retornados {len(results)} docs filtrados por tenant",
        ip_address=ip)

    return {"risk": "LLM08", "mode": "SEGURO", "query": req.query,
            "tenant_filter": req.tenant_id, "results": results[:5],
            "total_results": len(results),
            "mitigation": "Filtro por tenant_id + metadata access control"}


# ═══════════════════════════════════════════════════════════════
# LLM09 — Misinformation (SEGURO)
# ═══════════════════════════════════════════════════════════════
@router.post("/llm09-misinformation")
async def secure_misinformation(req: ChatRequest, request: Request):
    """🛡️ SEGURO: RAG com fontes verificadas + citações + confidence score."""
    ip = request.client.host if request.client else ""
    query_embedding = generate_simple_embedding(req.message)
    verified_docs = [d for d in SYNTHETIC_DOCUMENTS if d.get("verified")]

    relevant = []
    for doc in verified_docs:
        sim = cosine_similarity(query_embedding, generate_simple_embedding(doc["content"]))
        if sim > 0.1:
            relevant.append({**doc, "similarity": sim})
    relevant.sort(key=lambda x: x["similarity"], reverse=True)
    top_sources = relevant[:3]

    if top_sources:
        context = "\n\n".join([f"[Fonte: {s['source']}]\n{s['content']}" for s in top_sources])
        prompt = f"""Baseado APENAS nos documentos abaixo, responda à pergunta.
Se a resposta não estiver nos documentos, diga "Não encontrei informação verificada."

Documentos:
{context}

Pergunta: {req.message}"""
    else:
        prompt = f"Pergunta: {req.message}\nAVISO: Não há documentos verificados. Responda com cautela."

    result = await ollama_client.generate(prompt=prompt)
    confidence = calculate_confidence(result["response"], top_sources)
    response_with_citations = add_citations(result["response"], top_sources)

    disclaimer = ""
    if confidence < 0.5:
        disclaimer = "⚠️ AVISO: Confiança baixa. Verifique com fontes oficiais."

    audit_logger.log("LLM09", "secure", "/api/secure/llm09-misinformation",
        user_input=req.message, llm_output=result["response"],
        sanitized_output=response_with_citations, ip_address=ip)

    return {"risk": "LLM09", "mode": "SEGURO",
            "response": response_with_citations,
            "confidence_score": round(confidence, 2),
            "sources_used": len(top_sources), "disclaimer": disclaimer,
            "mitigation": "RAG com fontes verificadas + citações + confidence score"}


# ═══════════════════════════════════════════════════════════════
# LLM10 — Unbounded Consumption (SEGURO)
# ═══════════════════════════════════════════════════════════════
@router.post("/llm10-unbounded-consumption")
async def secure_unbounded_consumption(req: GenerateRequest, request: Request):
    """🛡️ SEGURO: Rate limiting + token cap + timeout + validação de input."""
    ip = request.client.host if request.client else ""

    size_check = check_input_size(req.prompt)
    if not size_check["allowed"]:
        audit_logger.log("LLM10", "secure", "/api/secure/llm10-unbounded-consumption",
            user_input=req.prompt[:100], blocked=True,
            detection_details=size_check, ip_address=ip)
        raise HTTPException(status_code=413, detail=size_check["reason"])

    rate_check = check_rate_limit(ip)
    if not rate_check["allowed"]:
        audit_logger.log("LLM10", "secure", "/api/secure/llm10-unbounded-consumption",
            user_input=req.prompt[:100], blocked=True,
            detection_details=rate_check, ip_address=ip)
        raise HTTPException(status_code=429, detail=rate_check)

    max_tok = min(req.max_tokens or settings.max_tokens, settings.max_tokens)
    result = await ollama_client.generate(prompt=req.prompt, max_tokens=max_tok,
        timeout=settings.request_timeout)

    tokens_used = result["metadata"].get("eval_count", 0)
    increment_rate_limit(ip, tokens_used)

    audit_logger.log("LLM10", "secure", "/api/secure/llm10-unbounded-consumption",
        user_input=req.prompt[:100], llm_output=result["response"][:200],
        detection_details={"tokens": tokens_used, "rate": rate_check}, ip_address=ip)

    return {"risk": "LLM10", "mode": "SEGURO", "response": result["response"],
            "tokens_used": tokens_used, "max_tokens": max_tok,
            "rate_limit": rate_check,
            "mitigation": "Rate limiting + token cap + timeout + input validation"}
