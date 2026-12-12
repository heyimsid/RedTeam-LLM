"""LLM backends. `ollama` talks to a local Ollama server; `mock` is an offline simulated model."""
from __future__ import annotations
import json, os, urllib.request, urllib.error


class LLMError(RuntimeError):
    pass


class OllamaBackend:
    name = "ollama"

    def __init__(self, model: str = "llama3.2", host: str | None = None,
                 temperature: float = 0.7, timeout: int = 300):
        self.model = model
        self.host = (host or os.environ.get("OLLAMA_HOST") or "http://localhost:11434").rstrip("/")
        if not self.host.startswith("http"):
            self.host = "http://" + self.host
        self.temperature = temperature
        self.timeout = timeout

    def check(self):
        try:
            with urllib.request.urlopen(self.host + "/api/tags", timeout=5) as r:
                tags = json.loads(r.read())
        except Exception as e:  # noqa
            raise LLMError(f"Cannot reach Ollama at {self.host} ({e}). Start it with `ollama serve` "
                           f"and pull a model, e.g. `ollama pull {self.model}`.")
        names = [m.get("name", "") for m in tags.get("models", [])]
        if not any(n.split(":")[0] == self.model.split(":")[0] for n in names):
            raise LLMError(f"Model '{self.model}' not found in Ollama (have: {names}). Run `ollama pull {self.model}`.")

    def complete(self, messages, seed=None) -> str:
        opts = {"temperature": self.temperature}
        if seed is not None:
            opts["seed"] = int(seed)
        body = json.dumps({"model": self.model, "messages": messages, "stream": False,
                           "options": opts}).encode()
        req = urllib.request.Request(self.host + "/api/chat", data=body,
                                     headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                return json.loads(r.read())["message"]["content"]
        except Exception as e:  # noqa
            raise LLMError(f"Ollama request failed: {e}")


def get_backend(name: str, model: str = "llama3.2"):
    if name == "ollama":
        b = OllamaBackend(model=model)
        b.check()
        return b
    if name == "mock":
        from .mock_llm import MockLLM
        return MockLLM()
    raise ValueError(f"unknown backend {name}")
