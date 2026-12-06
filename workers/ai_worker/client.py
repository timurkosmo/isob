# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

"""Копия client.py из Django-приложения. Самостоятельный, чтобы воркер не тянул Django."""
import json
import time
from dataclasses import dataclass
from urllib import request as urlreq, error as urlerr

from masking import mask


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


def chat(base_url, api_key, model, messages, *,
         temperature=0.2, max_tokens=1024,
         extra_headers=None, timeout=60):
    url = base_url.rstrip("/") + "/chat/completions"
    # пароли, токены, cookie и номера карт модели не отправляем
    messages = [{**m, "content": mask(str(m.get("content", "")))} for m in messages]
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
        "User-Agent": "ISOB-AI-Worker/1.0",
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
                return ChatResult(ok=False, http_status=resp.status,
                                   duration_ms=duration_ms,
                                   error=f"bad JSON: {ex}")
            try:
                text = payload["choices"][0]["message"]["content"]
            except (KeyError, IndexError, TypeError):
                return ChatResult(ok=False, http_status=resp.status,
                                   duration_ms=duration_ms,
                                   error="no choices[0].message.content",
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
        body = ""
        try:
            body = ex.read(2000).decode("utf-8", errors="replace")
        except Exception:
            pass
        return ChatResult(ok=False, http_status=ex.code,
                           duration_ms=duration_ms,
                           error=f"HTTP {ex.code}: {body[:500]}")
    except urlerr.URLError as ex:
        duration_ms = int((time.monotonic() - t0) * 1000)
        return ChatResult(ok=False, duration_ms=duration_ms,
                           error=f"connection error: {ex.reason}")
    except Exception as ex:
        duration_ms = int((time.monotonic() - t0) * 1000)
        return ChatResult(ok=False, duration_ms=duration_ms,
                           error=str(ex)[:500])
