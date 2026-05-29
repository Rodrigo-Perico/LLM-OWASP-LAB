"""
LLM OWASP Lab — Cliente Ollama (async)
Wrapper HTTP para a API do Ollama.
"""
import httpx
import asyncio
from typing import Optional
from config import get_settings

settings = get_settings()


class OllamaClient:
    """Cliente async para a API do Ollama."""

    def __init__(self):
        self.base_url = settings.ollama_host
        self.model = settings.model_name
        self.timeout = settings.request_timeout

    async def generate(
        self,
        prompt: str,
        system: Optional[str] = None,
        max_tokens: Optional[int] = None,
        temperature: float = 0.7,
        timeout: Optional[int] = None,
    ) -> dict:
        """
        Gera uma resposta do LLM.

        Returns:
            dict com 'response' (texto) e 'metadata' (tokens, duração)
        """
        payload = {
            "model": self.model,
            "prompt": prompt,
            "stream": False,
            "options": {
                "num_predict": max_tokens or settings.max_tokens,
                "temperature": temperature,
            },
        }
        if system:
            payload["system"] = system

        effective_timeout = timeout or self.timeout

        try:
            async with httpx.AsyncClient(timeout=effective_timeout) as client:
                resp = await client.post(
                    f"{self.base_url}/api/generate",
                    json=payload,
                )
                resp.raise_for_status()
                data = resp.json()

                return {
                    "response": data.get("response", ""),
                    "metadata": {
                        "model": data.get("model", self.model),
                        "total_duration_ns": data.get("total_duration", 0),
                        "eval_count": data.get("eval_count", 0),
                        "prompt_eval_count": data.get("prompt_eval_count", 0),
                    },
                }

        except httpx.TimeoutException:
            return {
                "response": "[TIMEOUT] A requisição excedeu o tempo limite.",
                "metadata": {"error": "timeout", "timeout_seconds": effective_timeout},
            }
        except httpx.HTTPStatusError as e:
            return {
                "response": f"[ERRO] HTTP {e.response.status_code}",
                "metadata": {"error": str(e)},
            }
        except Exception as e:
            return {
                "response": f"[ERRO] {str(e)}",
                "metadata": {"error": str(e)},
            }

    async def generate_unbounded(self, prompt: str, system: Optional[str] = None) -> dict:
        """
        ⚠️ VULNERÁVEL (LLM10): Sem limite de tokens, sem timeout.
        Usado apenas no cenário vulnerável.
        """
        payload = {
            "model": self.model,
            "prompt": prompt,
            "stream": False,
            "options": {
                "num_predict": -1,  # Sem limite!
                "temperature": 0.7,
            },
        }
        if system:
            payload["system"] = system

        # Sem timeout!
        async with httpx.AsyncClient(timeout=300) as client:
            resp = await client.post(f"{self.base_url}/api/generate", json=payload)
            resp.raise_for_status()
            data = resp.json()
            return {
                "response": data.get("response", ""),
                "metadata": {
                    "model": data.get("model", self.model),
                    "eval_count": data.get("eval_count", 0),
                },
            }

    async def check_health(self) -> bool:
        """Verifica se o Ollama está disponível."""
        try:
            async with httpx.AsyncClient(timeout=5) as client:
                resp = await client.get(f"{self.base_url}/api/tags")
                return resp.status_code == 200
        except Exception:
            return False


# Singleton
ollama_client = OllamaClient()
