"""
scanner/llm/providers.py - LLM saglayici backend'leri (cogu UCRETSIZ/ACIK KAYNAK).

Desteklenen saglayicilar:
  * "ollama"    : YEREL, ucretsiz, acik kaynak modeller (llama3.1, qwen2.5, mistral,
                  deepseek-r1, gemma2...). Ekstra Python paketi GEREKMEZ; sadece
                  'requests' (zaten kurulu) ile http://localhost:11434 uzerinden.
                  Kurulum: https://ollama.com  ->  ollama pull llama3.1
  * "openai"    : Herhangi bir OpenAI-UYUMLU uc: llama.cpp server, LM Studio, vLLM,
                  LocalAI, text-generation-webui, veya OpenRouter (ucretsiz modeller).
                  --llm-base-url ile verilir (or. http://localhost:8080/v1).
  * "anthropic" : Ucretli Claude API (opsiyonel; anahtar gerektirir).

Tasarim: her saglayici available()+complete() sunar; analist mantigi (digest, sema,
parse) saglayicidan bagimsizdir. Yerel modeller ucretsiz oldugundan maliyet 0'dir;
yine de kompakt digest + secici triyaj kucuk modelleri odakli ve hizli tutar.
"""
from __future__ import annotations

import json
import os
from typing import Dict, Optional, Tuple

import requests

DEFAULT_OLLAMA_URL = "http://localhost:11434"

# Saglayici basina varsayilan model (model bos birakilirsa).
DEFAULT_MODELS = {
    "ollama": "llama3.1",      # yaygin, ucretsiz, acik kaynak (ollama pull llama3.1)
    "openai": "",              # yerel/uzak model adini kullanici verir
    "anthropic": "claude-opus-5",
}

# Sadece anthropic (ucretli) icin fiyat (USD / 1M token).
_ANTHROPIC_PRICES = {
    "claude-opus-5": (5.0, 25.0),
    "claude-opus-4-8": (5.0, 25.0),
    "claude-sonnet-5": (2.0, 10.0),
    "claude-haiku-4-5": (1.0, 5.0),
    "claude-fable-5-1": (10.0, 50.0),
}


def resolve_model(cfg) -> str:
    return cfg.model or DEFAULT_MODELS.get(cfg.provider, "")


# --------------------------------------------------------------------------
# Saglam JSON cikarma (kucuk/acik modeller bazen JSON'u metne sarar)
# --------------------------------------------------------------------------
def extract_json(text: str) -> Optional[Dict]:
    """Metinden ilk gecerli JSON nesnesini cikarir; bulamazsa None."""
    if not text:
        return None
    t = text.strip()
    # ``` / ```json cerceve temizligi
    if t.startswith("```"):
        t = t.split("\n", 1)[1] if "\n" in t else t[3:]
        if t.rstrip().endswith("```"):
            t = t.rstrip()[:-3]
        t = t.strip()
    try:
        return json.loads(t)
    except Exception:
        pass
    # Dengeli { ... } blogunu tara (string/escape farkindaligiyla)
    start = t.find("{")
    if start == -1:
        return None
    depth = 0
    instr = False
    esc = False
    for i in range(start, len(t)):
        c = t[i]
        if esc:
            esc = False
            continue
        if c == "\\":
            esc = True
            continue
        if c == '"':
            instr = not instr
            continue
        if instr:
            continue
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                try:
                    return json.loads(t[start:i + 1])
                except Exception:
                    return None
    return None


def _usage(provider: str, model: str, it: int, ot: int,
           cr: int = 0, cost: float = 0.0, free: bool = True) -> Dict:
    return {
        "provider": provider, "model": model,
        "input_tokens": it or 0, "output_tokens": ot or 0,
        "cache_read_input_tokens": cr or 0,
        "estimated_cost_usd": round(cost, 6), "free": free,
    }


# --------------------------------------------------------------------------
# Ollama (yerel, ucretsiz, acik kaynak)  -- varsayilan
# --------------------------------------------------------------------------
def _ollama_available(cfg) -> str:
    base = (cfg.base_url or DEFAULT_OLLAMA_URL).rstrip("/")
    model = resolve_model(cfg)
    try:
        r = requests.get(base + "/api/tags", timeout=3)
        r.raise_for_status()
    except Exception as exc:  # noqa: BLE001
        return ("Ollama'ya baglanilamadi ({b}: {e}). Kurulum: https://ollama.com , "
                "sonra 'ollama serve' ve 'ollama pull {m}'.".format(
                    b=base, e=type(exc).__name__, m=model))
    try:
        tags = [m.get("name", "") for m in (r.json().get("models") or [])]
        if tags and not any(
                t == model or t.startswith(model + ":") or t.split(":")[0] == model
                for t in tags):
            return ("Ollama'da '{m}' modeli yok. Indir: 'ollama pull {m}'. "
                    "Mevcut: {have}".format(m=model, have=", ".join(tags[:6]) or "yok"))
    except Exception:  # noqa: BLE001
        pass
    return ""


def _ollama_complete(system: str, user: str, schema: Dict, cfg) -> Tuple[str, Dict]:
    base = (cfg.base_url or DEFAULT_OLLAMA_URL).rstrip("/")
    model = resolve_model(cfg)
    payload = {
        "model": model,
        "messages": [{"role": "system", "content": system},
                     {"role": "user", "content": user}],
        "stream": False,
        "format": schema,   # Ollama structured output (JSON semasi ile kisitli)
        "options": {"temperature": 0.1, "num_predict": cfg.max_output_tokens},
    }
    r = requests.post(base + "/api/chat", json=payload, timeout=cfg.timeout)
    r.raise_for_status()
    data = r.json()
    text = (data.get("message") or {}).get("content", "")
    return text, _usage("ollama", model,
                        data.get("prompt_eval_count", 0), data.get("eval_count", 0))


# --------------------------------------------------------------------------
# OpenAI-uyumlu uc (llama.cpp / LM Studio / vLLM / LocalAI / OpenRouter ...)
# --------------------------------------------------------------------------
def _openai_base(cfg) -> str:
    return (cfg.base_url or os.environ.get("SCANNER_LLM_BASE_URL", "")).rstrip("/")


def _openai_key(cfg) -> str:
    return (cfg.api_key or os.environ.get("SCANNER_LLM_API_KEY")
            or os.environ.get("OPENAI_API_KEY") or "")


def _openai_available(cfg) -> str:
    if not _openai_base(cfg):
        return ("OpenAI-uyumlu uc icin taban URL gerekir (--llm-base-url ya da "
                "SCANNER_LLM_BASE_URL). Or. http://localhost:8080/v1 veya "
                "https://openrouter.ai/api/v1")
    if not resolve_model(cfg):
        return "Model adi gerekir (--llm-model), or. 'qwen2.5' veya OpenRouter model id."
    return ""


def _openai_complete(system: str, user: str, schema: Dict, cfg) -> Tuple[str, Dict]:
    base = _openai_base(cfg)
    url = base + ("/chat/completions" if base.endswith("/v1")
                  else "/v1/chat/completions")
    model = resolve_model(cfg)
    headers = {"Content-Type": "application/json"}
    key = _openai_key(cfg)
    if key:
        headers["Authorization"] = "Bearer " + key
    payload = {
        "model": model,
        "messages": [{"role": "system", "content": system},
                     {"role": "user", "content": user}],
        "temperature": 0.1,
        "max_tokens": cfg.max_output_tokens,
        "response_format": {"type": "json_object"},
    }
    r = requests.post(url, json=payload, headers=headers, timeout=cfg.timeout)
    r.raise_for_status()
    data = r.json()
    text = data["choices"][0]["message"]["content"]
    u = data.get("usage") or {}
    # Yerel uclarda maliyet 0; uzak (OpenRouter vb.) icin bilinmiyor -> 0 gosterilir.
    return text, _usage("openai", model,
                        u.get("prompt_tokens", 0), u.get("completion_tokens", 0))


# --------------------------------------------------------------------------
# Anthropic (ucretli Claude API) -- opsiyonel
# --------------------------------------------------------------------------
def _anthropic_available(cfg) -> str:
    try:
        import anthropic  # noqa: F401
    except Exception:
        return "'anthropic' paketi kurulu degil (pip install anthropic)."
    has_cred = bool(
        cfg.api_key or os.environ.get("ANTHROPIC_API_KEY")
        or os.environ.get("ANTHROPIC_AUTH_TOKEN")
        or os.environ.get("ANTHROPIC_PROFILE")
        or os.path.isdir(os.path.expanduser("~/.config/anthropic"))
    )
    if not has_cred:
        return "ANTHROPIC_API_KEY tanimli degil (veya 'ant auth login' yapin)."
    return ""


def _anthropic_cost(model: str, usage) -> Dict:
    in_p, out_p = _ANTHROPIC_PRICES.get(model, (5.0, 25.0))
    it = getattr(usage, "input_tokens", 0) or 0
    ot = getattr(usage, "output_tokens", 0) or 0
    cr = getattr(usage, "cache_read_input_tokens", 0) or 0
    cc = getattr(usage, "cache_creation_input_tokens", 0) or 0
    cost = (it * in_p + cr * in_p * 0.1 + cc * in_p * 1.25 + ot * out_p) / 1_000_000
    return _usage("anthropic", model, it, ot, cr, cost, free=False)


def _anthropic_complete(system: str, user: str, schema: Dict, cfg) -> Tuple[str, Dict]:
    import anthropic
    client = (anthropic.Anthropic(api_key=cfg.api_key)
              if cfg.api_key else anthropic.Anthropic())
    model = resolve_model(cfg)
    resp = client.messages.create(
        model=model,
        max_tokens=cfg.max_output_tokens,
        system=[{"type": "text", "text": system,
                 "cache_control": {"type": "ephemeral"}}],
        output_config={"effort": cfg.effort,
                       "format": {"type": "json_schema", "schema": schema}},
        messages=[{"role": "user", "content": user}],
    )
    if getattr(resp, "stop_reason", None) == "refusal":
        det = getattr(resp, "stop_details", None)
        cat = getattr(det, "category", None) if det else None
        raise RuntimeError("LLM istegi reddetti (refusal; kategori=%s)" % cat)
    text = ""
    for b in resp.content:
        if getattr(b, "type", None) == "text":
            text = b.text
            break
    return text, _anthropic_cost(model, getattr(resp, "usage", None))


# --------------------------------------------------------------------------
# Dispatch
# --------------------------------------------------------------------------
_PROVIDERS = {
    "ollama": (_ollama_available, _ollama_complete),
    "openai": (_openai_available, _openai_complete),
    "anthropic": (_anthropic_available, _anthropic_complete),
}


def available(cfg) -> str:
    """Secili saglayici kullanilabilir mi? Degilse nedeni (string), aksi ''."""
    pair = _PROVIDERS.get(cfg.provider)
    if not pair:
        return "Bilinmeyen saglayici: '%s' (ollama|openai|anthropic)." % cfg.provider
    return pair[0](cfg)


def complete(system: str, user: str, schema: Dict, cfg) -> Tuple[str, Dict]:
    """Secili saglayici ile tek cagri; (metin, usage) doner."""
    return _PROVIDERS[cfg.provider][1](system, user, schema, cfg)
