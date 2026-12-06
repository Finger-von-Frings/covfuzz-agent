"""Unified OpenAI-compatible LLM client supporting DeepSeek API and local Ollama."""

from __future__ import annotations

import json
import os
import re
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional


@dataclass
class LLMResponse:
    content: str
    raw_content: str
    model: str
    prompt_tokens: int
    completion_tokens: int
    total_tokens: int
    latency_sec: float


def load_local_env(env_file: Optional[Path] = None) -> Dict[str, str]:
    """Load key=value pairs from isolated local env file without logging secrets."""
    loaded: Dict[str, str] = {}
    candidates = []
    if env_file:
        candidates.append(env_file)
    # Check workspace parent .env.local (kept outside the git repository)
    repo_root = Path(__file__).resolve().parents[1]
    candidates.extend([repo_root.parent / ".env.local", repo_root / ".env.local"])
    for path in candidates:
        if path.is_file():
            for line in path.read_text(encoding="utf-8").splitlines():
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                loaded[k.strip()] = v.strip().strip('"').strip("'")
            break
    return loaded


def strip_reasoning_tags(text: str) -> str:
    """Strip <think>...</think> reasoning blocks emitted by local reasoning/instruct models."""
    cleaned = re.sub(r"<think>.*?</think>", "", text, flags=re.DOTALL)
    return cleaned.strip()


class LLMClient:
    """Minimal, dependency-free OpenAI-compatible chat completion client."""

    def __init__(
        self,
        provider: str = "deepseek",
        model: Optional[str] = None,
        base_url: Optional[str] = None,
        api_key: Optional[str] = None,
        temperature: float = 0.2,
        max_tokens: int = 6000,
        timeout_sec: int = 240,
    ) -> None:
        local_env = load_local_env()
        self.provider = provider.lower()
        self.temperature = temperature
        self.max_tokens = max_tokens
        self.timeout_sec = timeout_sec

        if self.provider == "ollama":
            self.base_url = (
                base_url
                or os.environ.get("OLLAMA_BASE_URL")
                or "http://127.0.0.1:11434/v1"
            ).rstrip("/")
            self.model = model or os.environ.get("OLLAMA_MODEL") or "qwen3:4b-instruct"
            self.api_key = "ollama"
            self.max_tokens = min(max_tokens, 4096)
        else:
            self.max_tokens = max(max_tokens, 8000)
            self.base_url = (
                base_url
                or os.environ.get("LLM_BASE_URL")
                or os.environ.get("DEEPSEEK_BASE_URL")
                or local_env.get("DEEPSEEK_BASE_URL")
                or "https://api.deepseek.com/v1"
            ).rstrip("/")
            self.model = (
                model
                or os.environ.get("LLM_MODEL")
                or os.environ.get("DEEPSEEK_MODEL")
                or local_env.get("DEEPSEEK_MODEL")
                or "deepseek-chat"
            )
            self.api_key = (
                api_key
                or os.environ.get("LLM_API_KEY")
                or os.environ.get("DEEPSEEK_API_KEY")
                or local_env.get("DEEPSEEK_API_KEY")
                or ""
            )
            if not self.api_key:
                raise RuntimeError(
                    "Missing API key for online provider. Set LLM_API_KEY / DEEPSEEK_API_KEY "
                    "or switch --provider ollama."
                )

    def chat(self, messages: List[Dict[str, str]], temperature: Optional[float] = None) -> LLMResponse:
        send_msgs = [dict(m) for m in messages]
        if self.provider == "ollama" and "qwen3" in self.model.lower() and send_msgs:
            send_msgs[-1]["content"] = send_msgs[-1]["content"] + "\n/no_think"
        payload: Dict[str, object] = {
            "model": self.model,
            "messages": send_msgs,
            "temperature": self.temperature if temperature is None else temperature,
            "max_tokens": self.max_tokens,
        }

        body = json.dumps(payload).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {self.api_key}",
        }

        last_err: Optional[Exception] = None
        for attempt in range(3):
            t0 = time.monotonic()
            try:
                req = urllib.request.Request(
                    f"{self.base_url}/chat/completions",
                    data=body,
                    headers=headers,
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=self.timeout_sec) as resp:
                    raw_json = json.loads(resp.read().decode("utf-8"))
                dt = time.monotonic() - t0
                raw_text = raw_json["choices"][0]["message"]["content"] or ""
                cleaned = strip_reasoning_tags(raw_text)
                usage = raw_json.get("usage") or {}
                p_tok = int(usage.get("prompt_tokens") or 0)
                c_tok = int(usage.get("completion_tokens") or 0)
                t_tok = int(usage.get("total_tokens") or (p_tok + c_tok))
                return LLMResponse(
                    content=cleaned,
                    raw_content=raw_text,
                    model=str(raw_json.get("model") or self.model),
                    prompt_tokens=p_tok,
                    completion_tokens=c_tok,
                    total_tokens=t_tok,
                    latency_sec=round(dt, 3),
                )
            except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, KeyError) as exc:
                last_err = exc
                time.sleep(2.0 * (attempt + 1))

        raise RuntimeError(f"LLM call failed after 3 attempts ({self.provider}/{self.model}): {last_err}")
