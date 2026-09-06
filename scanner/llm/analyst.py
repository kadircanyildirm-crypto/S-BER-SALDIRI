"""
scanner/llm/analyst.py - Saglayicidan bagimsiz LLM analist katmani.

FELSEFE (Strix'in tersi):
  Strix, LLM'i tarayiciyi *suruklyen* otonom ajan olarak kullanir -> cok token/para
  yakar. Biz LLM'i, deterministik kontroller ZATEN bulduktan sonra devreye giren
  bir *analist* olarak kullaniriz. Agir is (HTTP, payload, tespit) bedava/deterministik
  kalir; LLM yalnizca kendi guclu oldugu ise girer:

    1) triyaj   : belirsiz ("Olasi") bulgular gercek mi, yanlis-pozitif mi?
    2) zincir   : ayri bulgulari birlestirip saldiri senaryosu (kill-chain) cikar.
    3) oncelik  : gercek-dunya somurulebilirligine gore siralama.
    4) ozet     : 2-3 cumlelik yonetici risk ozeti.

SAGLAYICI (varsayilan UCRETSIZ/ACIK KAYNAK):
  ollama (yerel, ucretsiz) | openai (OpenAI-uyumlu yerel/uzak uc) | anthropic (ucretli).
  Ayrinti: scanner/llm/providers.py

TOKEN/KAYNAK TASARRUFU:
  * Bulgular kompakt bir "digest"e indirgenir (ham HTTP govdesi gonderilmez).
  * Sadece BELIRSIZ bulgular triyaja gonderilir; "Kesin"ler LLM'i atlar.
  * TEK cagri; structured output ile kisa/kesin cikti.
  * Bulgu sayisi max_findings ile ust-sinirli; kucuk yerel modeller odakli kalir.
  * Yerel modellerde maliyet 0; anthropic'te gercek token+maliyet raporlanir.

Etik: Bu katman yalnizca YETKILI tarama sonuclarini analiz eder; hedefe istek
gondermez, exploit uretmez. Saglayici yoksa tarama aynen calisir; analiz atlanir.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from . import providers
from .providers import DEFAULT_MODELS, resolve_model

# Geriye uyum icin (eski ice aktarmalar): anthropic varsayilan modeli.
DEFAULT_MODEL = DEFAULT_MODELS["anthropic"]


# --------------------------------------------------------------------------
# Yapilandirma
# --------------------------------------------------------------------------
@dataclass
class LLMConfig:
    """LLM analist ayarlari (hepsi CLI/env ile gecilir)."""
    enabled: bool = False
    provider: str = "ollama"               # ollama | openai | anthropic
    model: str = ""                        # bos -> saglayici varsayilani
    base_url: str = ""                      # ollama/openai uc adresi
    api_key: Optional[str] = None          # openai(uzak)/anthropic icin
    effort: str = "low"                    # sadece anthropic: low|medium|high|xhigh|max
    max_findings: int = 40                 # LLM'e gonderilecek azami bulgu
    max_evidence_chars: int = 200          # her bulgunun kaniti bu kadar kirpilir
    max_output_tokens: int = 3000          # cikti kisa/yapisal -> kucuk tutulur
    timeout: float = 120.0                 # yerel modeller yavas olabilir

    @classmethod
    def from_env(cls, **over) -> "LLMConfig":
        import os
        cfg = cls(
            provider=os.environ.get("SCANNER_LLM_PROVIDER", "ollama"),
            model=os.environ.get("SCANNER_LLM_MODEL", ""),
            base_url=os.environ.get("SCANNER_LLM_BASE_URL", ""),
            api_key=os.environ.get("SCANNER_LLM_API_KEY"),
            effort=os.environ.get("SCANNER_LLM_EFFORT", "low"),
        )
        for k, v in over.items():
            if v is not None:
                setattr(cfg, k, v)
        return cfg


# --------------------------------------------------------------------------
# Analiz sonucu
# --------------------------------------------------------------------------
@dataclass
class LLMAnalysis:
    """LLM analist ciktisi (rapora/JSON'a gomulur)."""
    summary: str = ""
    triage: List[Dict] = field(default_factory=list)   # {id,verdict,confidence,reason}
    chains: List[Dict] = field(default_factory=list)   # {name,finding_ids,severity,narrative}
    priority: List[int] = field(default_factory=list)  # bulgu id'leri (en acil once)
    provider: str = ""
    model: str = ""
    usage: Dict = field(default_factory=dict)           # token + maliyet (yerel: free)
    error: str = ""                                     # doluysa analiz yapilamadi

    def ok(self) -> bool:
        return not self.error


# --------------------------------------------------------------------------
# Kullanilabilirlik (saglayiciya devreder)
# --------------------------------------------------------------------------
def is_available(cfg: Optional[LLMConfig] = None) -> str:
    """Analiz calistirilabilir mi? Calistirilamiyorsa nedeni (string), aksi ''."""
    return providers.available(cfg or LLMConfig())


# --------------------------------------------------------------------------
# Kompakt digest (token/kaynak tasarrufunun kalbi)
# --------------------------------------------------------------------------
def _needs_triage(f) -> bool:
    """Belirsiz bulgu mu? Sadece bunlar triyaja gonderilir (Kesin'ler atlanir)."""
    conf = (getattr(f, "confidence", "") or "").lower()
    if "dogruland" in conf:      # zaten 2x dogrulanmis -> triyaj gereksiz
        return False
    return "olas" in conf or "olası" in conf


def build_digest(findings, cfg: LLMConfig):
    """
    Bulgulari LLM'e gidecek kompakt listeye indirger.
    Ciddiyete gore siralar, max_findings ile keser, kaniti/URL'i kirpar.
    Doner: (digest_listesi, kesilen_sayisi)
    """
    ordered = sorted(findings, key=lambda f: f.sort_key())
    truncated = max(0, len(ordered) - cfg.max_findings)
    ordered = ordered[: cfg.max_findings]

    ev = cfg.max_evidence_chars
    digest = []
    for i, f in enumerate(ordered):
        url = f.url or ""
        if len(url) > 120:
            url = url[:117] + "..."
        evidence = (f.evidence or "").replace("\n", " ")
        if len(evidence) > ev:
            evidence = evidence[: ev - 3] + "..."
        digest.append({
            "id": i,
            "check": f.check_id,
            "title": f.title,
            "severity": f.severity,
            "confidence": f.confidence,
            "url": url,
            "param": f.param or "",
            "cwe": f.cwe or "",
            "evidence": evidence,
            "needs_triage": _needs_triage(f),
        })
    return digest, truncated


# --------------------------------------------------------------------------
# Istem + sema
# --------------------------------------------------------------------------
SYSTEM_PROMPT = (
    "Sen kidemli bir sizma testi (pentest) analistisin. Sana YETKILI bir DAST "
    "taramasindan cikan, deterministik olarak bulunmus zafiyet bulgularinin "
    "kompakt bir listesi verilecek. Gorevin yeni saldiri YAPMAK degil; mevcut "
    "bulgulari UZMAN gozuyle yorumlamak:\n"
    "1) TRIYAJ: needs_triage=true olan bulgular icin gercek pozitif mi, yanlis "
    "pozitif mi karar ver. needs_triage=false olanlar icin triyaj URETME.\n"
    "2) ZINCIR: ayri bulgulari birlestirip gercekci saldiri senaryolari "
    "(kill-chain) cikar (or. zayif JWT + IDOR -> hesap devralma). Yoksa bos birak.\n"
    "3) ONCELIK: TUM bulgulari gercek-dunya somurulebilirligine gore sirala "
    "(en acil bulgunun id'si basta).\n"
    "4) OZET: en fazla 3 cumlelik, Turkce, yonetici duzeyinde risk ozeti.\n"
    "Kisa ve teknik ol. Uydurma; yalnizca verilen kanitlara dayan. "
    "Cikti tumuyle Turkce olsun."
)

# Kucuk/acik modeller icin cikti seklini net anlatan kisa ipucu (prompt'a eklenir).
SCHEMA_HINT = (
    "SADECE su anahtarlara sahip GECERLI bir JSON nesnesi dondur, baska hicbir metin "
    "ekleme: {\"summary\": string, "
    "\"triage\": [{\"id\": int, \"verdict\": "
    "\"true_positive|false_positive|needs_review\", "
    "\"confidence\": \"high|medium|low\", \"reason\": string}], "
    "\"chains\": [{\"name\": string, \"finding_ids\": [int], "
    "\"severity\": \"Critical|High|Medium|Low\", \"narrative\": string}], "
    "\"priority\": [int]}"
)

# structured output semasi (Ollama 'format' / Anthropic json_schema).
_SCHEMA = {
    "type": "object",
    "properties": {
        "summary": {"type": "string"},
        "triage": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "id": {"type": "integer"},
                    "verdict": {"type": "string",
                                "enum": ["true_positive", "false_positive", "needs_review"]},
                    "confidence": {"type": "string", "enum": ["high", "medium", "low"]},
                    "reason": {"type": "string"},
                },
                "required": ["id", "verdict", "confidence", "reason"],
                "additionalProperties": False,
            },
        },
        "chains": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "name": {"type": "string"},
                    "finding_ids": {"type": "array", "items": {"type": "integer"}},
                    "severity": {"type": "string",
                                 "enum": ["Critical", "High", "Medium", "Low"]},
                    "narrative": {"type": "string"},
                },
                "required": ["name", "finding_ids", "severity", "narrative"],
                "additionalProperties": False,
            },
        },
        "priority": {"type": "array", "items": {"type": "integer"}},
    },
    "required": ["summary", "triage", "chains", "priority"],
    "additionalProperties": False,
}


# --------------------------------------------------------------------------
# Ana giris
# --------------------------------------------------------------------------
def analyze(result, cfg: LLMConfig, progress=None) -> LLMAnalysis:
    """
    ScanResult'i LLM ile analiz eder. Herhangi bir hata durumunda LLMAnalysis.error
    doldurulur ve TARAMA ETKILENMEZ (analiz tamamen opsiyoneldir).
    """
    say = progress or (lambda _m: None)
    model = resolve_model(cfg)

    reason = is_available(cfg)
    if reason:
        return LLMAnalysis(provider=cfg.provider, model=model, error=reason)
    if not result.findings:
        return LLMAnalysis(provider=cfg.provider, model=model,
                           error="Bulgu yok; analiz atlandi.")

    digest, truncated = build_digest(result.findings, cfg)
    n_tri = sum(1 for d in digest if d["needs_triage"])
    say("LLM analiz: {n} bulgu ({t} triyaj) -> {p}/{m}".format(
        n=len(digest), t=n_tri, p=cfg.provider, m=model))

    user_payload = {
        "target": result.target,
        "finding_count": len(result.findings),
        "sent": len(digest),
        "truncated": truncated,
        "findings": digest,
    }
    user_msg = (
        "Hedef: " + str(result.target) + "\n"
        + SCHEMA_HINT + "\n\n"
        + "Bulgular (JSON):\n"
        + json.dumps(user_payload, ensure_ascii=False)
    )

    try:
        text, usage = providers.complete(SYSTEM_PROMPT, user_msg, _SCHEMA, cfg)
    except Exception as exc:  # noqa: BLE001 -> analiz opsiyonel; tarayiciyi dusurmesin
        return LLMAnalysis(provider=cfg.provider, model=model,
                           error="LLM cagrisi basarisiz: " + repr(exc))

    data = providers.extract_json(text)
    if data is None:
        return LLMAnalysis(provider=cfg.provider, model=model,
                           error="LLM ciktisi JSON olarak cozulemedi.")

    say("LLM analiz bitti: in={i} out={o}{c}{d}".format(
        i=usage.get("input_tokens", 0), o=usage.get("output_tokens", 0),
        c=(" cache_read=%d" % usage["cache_read_input_tokens"]
           if usage.get("cache_read_input_tokens") else ""),
        d=(" (ucretsiz/yerel)" if usage.get("free")
           else " ~$%s" % usage.get("estimated_cost_usd", 0))))

    return LLMAnalysis(
        summary=data.get("summary", ""),
        triage=data.get("triage", []) or [],
        chains=data.get("chains", []) or [],
        priority=data.get("priority", []) or [],
        provider=cfg.provider,
        model=model,
        usage=usage,
    )
