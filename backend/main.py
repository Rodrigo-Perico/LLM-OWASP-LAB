"""
╔══════════════════════════════════════════════════════════════╗
║  LLM OWASP Lab — FastAPI Application Entry Point            ║
║  🔬 Laboratório educacional para OWASP Top 10 for LLMs 2025 ║
╚══════════════════════════════════════════════════════════════╝
"""
from contextlib import asynccontextmanager
from pathlib import Path
from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse

from database import init_db
from routes.vulnerable import router as vuln_router
from routes.secure import router as secure_router
from utils.logger import audit_logger
from llm_client import ollama_client

# Resolve static dir: Docker = /app/static, Local = ../frontend
_HERE = Path(__file__).resolve().parent
STATIC_DIR = Path("/app/static") if Path("/app/static").exists() else _HERE.parent / "frontend"


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Startup e shutdown."""
    audit_logger.log_warning("🔬 LLM OWASP Lab iniciando...")
    await init_db()
    audit_logger.log_warning("✅ Database inicializado")
    healthy = await ollama_client.check_health()
    audit_logger.log_warning(f"Ollama: {'✅ Online' if healthy else '⚠️ Offline'}")
    yield
    audit_logger.log_warning("🛑 LLM OWASP Lab encerrando...")


app = FastAPI(
    title="🔬 LLM OWASP Lab",
    description="Laboratório educacional para testar OWASP Top 10 for LLMs 2025",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(CORSMiddleware, allow_origins=["*"],
    allow_methods=["*"], allow_headers=["*"])

# Rotas
app.include_router(vuln_router)
app.include_router(secure_router)


@app.get("/health")
async def health():
    ollama_ok = await ollama_client.check_health()
    return {"status": "ok", "ollama": ollama_ok}


@app.get("/")
async def root():
    return FileResponse(str(STATIC_DIR / "index.html"))


# Montar arquivos estáticos
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
