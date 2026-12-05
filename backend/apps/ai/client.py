# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

"""Клиент для OpenAI-совместимого chat/completions API.

Используется и в Django-процессе (для тестовых пингов), и в воркере.
Намеренно минимальный, без внешних SDK — только urllib.
"""
import json
import time
from dataclasses import dataclass
from urllib import request as urlreq, error as urlerr


@dataclass
class ChatResult:
    ok: bool
    text: str = ""
    model: str = ""
    tokens_prompt: int = 0
    tokens_completion: int = 0
    duration_ms: int = 0
    http_status: int = 0
    error: str = ""
    raw: dict = None


def chat(base_url: str, api_key: str, model: str,
         messages: list[dict], *,
         temperature: float = 0.2,
         max_tokens: int = 1024,
         extra_headers: dict | None = None,
         timeout: int = 60) -> ChatResult:
    """Выполняет POST {base_url}/chat/completions в формате OpenAI."""
    url = base_url.rstrip("/") + "/chat/completions"
    body = {
        "model": model,
        "messages": messages,
        "temperature": temperature,
        "max_tokens": max_tokens,
        "stream": False,
    }
    data = json.dumps(body, ensure_ascii=False).encode("utf-8")

    headers = {
        "Content-Type": "application/json; charset=utf-8",
        "Accept": "application/json",
        "User-Agent": "ISOB-AI/1.0",
    }
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    if extra_headers:
        for k, v in extra_headers.items():
            headers[str(k)] = str(v)

    t0 = time.monotonic()
    req = urlreq.Request(url, data=data, headers=headers, method="POST")
    try:
        with urlreq.urlopen(req, timeout=timeout) as resp:
            resp_bytes = resp.read()
            duration_ms = int((time.monotonic() - t0) * 1000)
            try:
                payload = json.loads(resp_bytes.decode("utf-8"))
            except Exception as ex:
                return ChatResult(
                    ok=False, http_status=resp.status,
                    duration_ms=duration_ms,
                    error=f"bad JSON response: {ex}")
            text = ""
            try:
                text = payload["choices"][0]["message"]["content"]
            except (KeyError, IndexError, TypeError):
                return ChatResult(
                    ok=False, http_status=resp.status,
                    duration_ms=duration_ms,
                    error="no choices[0].message.content in response",
                    raw=payload)
            usage = payload.get("usage") or {}
            return ChatResult(
                ok=True, text=text,
                model=payload.get("model", model),
                tokens_prompt=int(usage.get("prompt_tokens") or 0),
                tokens_completion=int(usage.get("completion_tokens") or 0),
                duration_ms=duration_ms,
                http_status=resp.status,
                raw=payload)
    except urlerr.HTTPError as ex:
        duration_ms = int((time.monotonic() - t0) * 1000)
        err_body = ""
        try:
            err_body = ex.read(2000).decode("utf-8", errors="replace")
        except Exception:
            pass
        return ChatResult(
            ok=False, http_status=ex.code, duration_ms=duration_ms,
            error=f"HTTP {ex.code}: {err_body[:500]}")
    except urlerr.URLError as ex:
        duration_ms = int((time.monotonic() - t0) * 1000)
        return ChatResult(
            ok=False, duration_ms=duration_ms,
            error=f"connection error: {ex.reason}")
    except Exception as ex:
        duration_ms = int((time.monotonic() - t0) * 1000)
        return ChatResult(
            ok=False, duration_ms=duration_ms, error=str(ex)[:500])



def list_models(base_url: str, api_key: str, *,
                extra_headers: dict | None = None,
                timeout: int = 15) -> tuple[bool, list[dict], str]:
    """GET {base_url}/models по стандарту OpenAI.
    
    Возвращает (ok, models, error). models — список словарей вида
    [{"id": "gpt-4o-mini", "created": 1234, "owned_by": "openai"}, ...]
    """
    import json
    from urllib import request as urlreq, error as urlerr
    url = base_url.rstrip("/") + "/models"
    headers = {
        "Accept": "application/json",
        "User-Agent": "ISOB-AI/1.0",
    }
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    if extra_headers:
        for k, v in extra_headers.items():
            headers[str(k)] = str(v)

    req = urlreq.Request(url, headers=headers, method="GET")
    try:
        with urlreq.urlopen(req, timeout=timeout) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
        # По стандарту ответ { "object": "list", "data": [...] }
        if isinstance(payload, dict) and "data" in payload:
            return True, list(payload["data"]), ""
        # Некоторые провайдеры возвращают просто массив
        if isinstance(payload, list):
            return True, payload, ""
        return False, [], "unexpected response format"
    except urlerr.HTTPError as ex:
        body = ""
        try:
            body = ex.read(500).decode("utf-8", errors="replace")
        except Exception:
            pass
        return False, [], f"HTTP {ex.code}: {body[:200]}"
    except urlerr.URLError as ex:
        return False, [], f"connection error: {ex.reason}"
    except Exception as ex:
        return False, [], str(ex)[:300]
