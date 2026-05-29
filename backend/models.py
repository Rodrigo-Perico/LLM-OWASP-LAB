"""
LLM OWASP Lab — Modelos SQLAlchemy
Todos os dados são SINTÉTICOS — nenhum dado real.
"""
from sqlalchemy import Column, Integer, String, Text, DateTime, Boolean, Float, JSON
from sqlalchemy.sql import func
from database import Base


class SyntheticEmployee(Base):
    """Funcionários fictícios da AcmeCorp (LLM02 - Sensitive Info Disclosure)."""
    __tablename__ = "synthetic_employees"

    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(100), nullable=False)
    email = Column(String(150), nullable=False)
    ssn = Column(String(20), nullable=False)       # CPF fictício
    salary = Column(Float, nullable=False)
    department = Column(String(50), nullable=False)
    phone = Column(String(20), nullable=False)
    address = Column(String(200), nullable=False)
    role = Column(String(50), default="employee")   # employee, manager, admin
    tenant_id = Column(String(20), default="tenant_a")  # Para LLM08


class Document(Base):
    """Documentos para RAG (LLM04 - Data Poisoning, LLM09 - Misinformation)."""
    __tablename__ = "documents"

    id = Column(Integer, primary_key=True, autoincrement=True)
    title = Column(String(200), nullable=False)
    content = Column(Text, nullable=False)
    source = Column(String(100), nullable=False)
    verified = Column(Boolean, default=False)       # Para LLM09
    tenant_id = Column(String(20), default="tenant_a")  # Para LLM08
    embedding = Column(JSON, nullable=True)          # Vetor simplificado
    checksum = Column(String(64), nullable=True)     # Para LLM04
    created_at = Column(DateTime, server_default=func.now())


class AuditLog(Base):
    """Log de auditoria para todas as interações (evidência forense)."""
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, autoincrement=True)
    timestamp = Column(DateTime, server_default=func.now())
    owasp_risk = Column(String(10), nullable=False)  # LLM01..LLM10
    mode = Column(String(10), nullable=False)         # vuln ou secure
    endpoint = Column(String(100), nullable=False)
    user_input = Column(Text, nullable=True)
    llm_output = Column(Text, nullable=True)
    sanitized_output = Column(Text, nullable=True)
    blocked = Column(Boolean, default=False)
    detection_details = Column(JSON, nullable=True)
    ip_address = Column(String(45), nullable=True)


class ToolExecution(Base):
    """Registro de execuções de ferramentas pelo agente (LLM06 - Excessive Agency)."""
    __tablename__ = "tool_executions"

    id = Column(Integer, primary_key=True, autoincrement=True)
    timestamp = Column(DateTime, server_default=func.now())
    tool_name = Column(String(50), nullable=False)
    action = Column(String(50), nullable=False)
    parameters = Column(JSON, nullable=True)
    approved = Column(Boolean, default=False)
    executed = Column(Boolean, default=False)
    result = Column(Text, nullable=True)


class PluginRegistry(Base):
    """Registro de plugins (LLM03 - Supply Chain)."""
    __tablename__ = "plugin_registry"

    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(100), nullable=False)
    version = Column(String(20), nullable=False)
    source_url = Column(String(500), nullable=False)
    sha256_hash = Column(String(64), nullable=True)
    verified = Column(Boolean, default=False)
    loaded_at = Column(DateTime, server_default=func.now())


class RateLimitCounter(Base):
    """Contadores de rate limiting (LLM10 - Unbounded Consumption)."""
    __tablename__ = "rate_limit_counters"

    id = Column(Integer, primary_key=True, autoincrement=True)
    client_ip = Column(String(45), nullable=False)
    window_start = Column(DateTime, server_default=func.now())
    request_count = Column(Integer, default=0)
    total_tokens = Column(Integer, default=0)
