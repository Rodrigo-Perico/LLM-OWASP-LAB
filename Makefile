# ╔══════════════════════════════════════════════════════════╗
# ║  LLM OWASP Lab — Makefile                               ║
# ╚══════════════════════════════════════════════════════════╝

.PHONY: help setup start stop pull-model logs test clean

help: ## Mostra esta ajuda
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | \
		awk 'BEGIN {FS = ":.*?## "}; {printf "\033[36m%-20s\033[0m %s\n", $$1, $$2}'

setup: ## Setup inicial: copia .env, builda e puxa modelo
	@test -f .env || cp .env.example .env
	docker compose build
	@echo "✅ Setup completo. Execute: make pull-model && make start"

pull-model: ## Baixa o modelo tinyllama no Ollama
	docker compose up -d ollama
	@echo "⏳ Aguardando Ollama iniciar..."
	@sleep 5
	docker compose exec ollama ollama pull tinyllama
	@echo "✅ Modelo tinyllama baixado com sucesso"

start: ## Inicia todos os serviços
	docker compose up -d
	@echo "╔══════════════════════════════════════════╗"
	@echo "║  🔬 LLM OWASP Lab iniciado!              ║"
	@echo "║                                          ║"
	@echo "║  UI:      http://localhost:8000           ║"
	@echo "║  API:     http://localhost:8000/docs      ║"
	@echo "║  Ollama:  http://localhost:11434           ║"
	@echo "╚══════════════════════════════════════════╝"

stop: ## Para todos os serviços
	docker compose down
	@echo "🛑 Serviços parados"

logs: ## Mostra logs em tempo real
	docker compose logs -f backend

audit-log: ## Mostra o log de auditoria
	@cat logs/audit.jsonl 2>/dev/null | python3 -m json.tool || echo "Nenhum log ainda"

test: ## Executa testes OWASP
	docker compose exec backend python -m pytest tests/ -v --tb=short

clean: ## Remove tudo (containers, volumes, dados)
	docker compose down -v
	rm -rf data/*.db logs/*.jsonl
	@echo "🧹 Limpeza completa"

status: ## Verifica status dos serviços
	docker compose ps
	@echo ""
	@echo "── Modelo Ollama ──"
	@curl -s http://localhost:11434/api/tags 2>/dev/null | python3 -m json.tool || echo "Ollama offline"
