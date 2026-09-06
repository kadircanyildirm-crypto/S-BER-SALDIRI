"""
scan.py - ETIK WEB ZAFIYET TARAYICISI (DAST)  |  Ana CLI
========================================================
Kendi uygulamanizin gercek guvenlik aciklarini bulmak icin. Gercek tespit
teknikleri (SQLi/XSS/komut enjeksiyonu/traversal/redirect + pasif kontroller)
kullanir; yikici degildir (veri silmez, DoS yapmaz).

ETIK: Yalnizca SAHIBI oldugunuz ya da YAZILI IZNINIZ olan hedefleri tarayin.
Hedef, kapsam (scope) dosyasinda tanimli olmali; degilse istek gonderilmez.

Kullanim:
  # 1) Once dahili test hedefine karsi calistirip aracin gercekten
  #    bulgu urettigini gorun (kapsam otomatik izinli):
  python scan.py --demo

  # 2) Kendi uygulamaniza karsi:
  python scan.py https://uygulamam.example --scope-file scope.txt
  python scan.py https://uygulamam.example --scope uygulamam.example --i-am-authorized
  python scan.py http://127.0.0.1:8000 --scope 127.0.0.1 --html rapor.html --json rapor.json

Secenekler:
  --scope HOST         Kapsama tek host/kalip ekle (birden cok kez verilebilir)
  --scope-file DOSYA   Kapsam kaliplarini dosyadan yukle (varsayilan: scope.txt varsa)
  --i-am-authorized    Yetki onayini etkilesimsiz ver (CI/otomasyon icin)
  --only ID[,ID]       Sadece bu kontrolleri calistir (sqli,xss,cmdi,lfi,...)
  --skip ID[,ID]       Bu kontrolleri atla
  --delay SANIYE       Istekler arasi gecikme (varsayilan 0.3)
  --max-pages N        Gezilecek azami sayfa (varsayilan 60)
  --max-depth N        Gezinme derinligi (varsayilan 3)
  --insecure           TLS sertifika dogrulamasini kapat (self-signed lab icin)
  --html DOSYA         HTML rapor yaz
  --json DOSYA         JSON rapor yaz
  --list-checks        Kontrolleri listele ve cik
"""
from __future__ import annotations

import argparse
import sys

# Windows konsollari (cp1254 vb.) hedeften gelen Unicode icerigi basamayabilir;
# cikti akislarini UTF-8'e cevir (destekleyen surumlerde sessizce gecerli).
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8")  # Python 3.7+
    except (AttributeError, ValueError):
        pass
import threading
import time
from urllib.parse import urlparse

from scanner.auth import AuthConfig, apply_auth
from scanner.checks import all_checks, checks_by_id
from scanner.checks.xxe import XxeCheck
from scanner.engine import run_scan
from scanner.http_client import Client
from scanner.oob import OOBListener
from scanner.report import to_console, to_html, to_json, to_sarif
from scanner.scope import (
    AuthorizationError,
    OutOfScopeError,
    Scope,
    confirm_authorization,
)

DEMO_URL = "http://127.0.0.1:5000"


def _progress(msg: str) -> None:
    print("  - " + msg)


def _start_demo_target() -> "object":
    """Dahili zafiyetli hedefi ayri thread'de baslatir (self-test icin)."""
    from werkzeug.serving import make_server
    from lab.vulnerable_app import create_app

    srv = make_server("127.0.0.1", 5000, create_app(), threaded=True)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    # Hazir olmasini bekle
    import requests
    for _ in range(50):
        try:
            requests.get(DEMO_URL + "/", timeout=1)
            break
        except requests.RequestException:
            time.sleep(0.1)
    return srv


def _select_checks(only: str, skip: str):
    checks = all_checks()
    if only:
        ids = {x.strip() for x in only.split(",") if x.strip()}
        checks = [c for c in checks if c.id in ids]
    if skip:
        ids = {x.strip() for x in skip.split(",") if x.strip()}
        checks = [c for c in checks if c.id not in ids]
    return checks


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(add_help=True, description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("target", nargs="?", help="Hedef URL (ornek: https://app.example)")
    parser.add_argument("--demo", action="store_true",
                        help="Dahili zafiyetli hedefe karsi calistir (self-test)")
    parser.add_argument("--scope", action="append", default=[], metavar="HOST")
    parser.add_argument("--scope-file", default=None, metavar="DOSYA")
    parser.add_argument("--i-am-authorized", action="store_true")
    parser.add_argument("--only", default="")
    parser.add_argument("--skip", default="")
    parser.add_argument("--delay", type=float, default=0.3)
    parser.add_argument("--timeout", type=float, default=12.0)
    parser.add_argument("--max-pages", type=int, default=60)
    parser.add_argument("--max-depth", type=int, default=3)
    parser.add_argument("--insecure", action="store_true")
    parser.add_argument("--html", default=None)
    parser.add_argument("--json", default=None)
    parser.add_argument("--list-checks", action="store_true")
    # Kimlik dogrulamali tarama
    parser.add_argument("--cookie", default=None,
                        help='Hazir cerez: "session=...; token=..."')
    parser.add_argument("--login-url", default=None)
    parser.add_argument("--login-data", default=None,
                        help='Form-encoded: "user=a&pass=b"')
    parser.add_argument("--login-check-url", default=None)
    parser.add_argument("--logged-in-indicator", default=None,
                        help="Giris yapilinca gorunen metin (dogrulama icin)")
    # Out-of-band (SSRF/XXE geri-cagri) dinleyicisi
    parser.add_argument("--oob-host", default="127.0.0.1",
                        help="Hedefin geri arayabilecegi adres (varsayilan 127.0.0.1)")
    parser.add_argument("--oob-port", type=int, default=0)
    parser.add_argument("--no-oob", action="store_true",
                        help="OOB dinleyiciyi kapat (kor SSRF/XXE atlanir)")
    parser.add_argument("--xml-endpoint", action="append", default=[],
                        help="XXE icin ek XML ucu (birden cok kez verilebilir)")
    # SPA/API endpoint kesfi (Strix-yonu upgrade)
    parser.add_argument("--endpoints", default=None,
                        help="Endpoint listesi dosyasi (METHOD /path?x=1 [json body])")
    parser.add_argument("--openapi", default=None,
                        help="OpenAPI 3 / Swagger 2 spec (json) dosyasi")
    parser.add_argument("--har", default=None,
                        help="Tarayici DevTools HAR kaydi (json)")
    parser.add_argument("--no-js-discovery", action="store_true",
                        help="JS bundle'larindan API endpoint kesfini kapat")
    parser.add_argument("--browser", action="store_true",
                        help="Gercek tarayici (headless Chromium) ile JS-render + "
                             "istek yakalama (Playwright gerekir)")
    parser.add_argument("--verify", action="store_true",
                        help="Adversarial dogrulama: aktif bulgulari ikinci turda "
                             "yeniden test et; tekrar etmeyeni (yanlis-pozitif) ele")
    parser.add_argument("--sca", default=None,
                        help="Bagimlilik (SCA) taramasi icin proje klasoru")
    parser.add_argument("--sarif", default=None,
                        help="SARIF cikti dosyasi (GitHub code-scanning / CI)")
    # --- LLM analist katmani (opsiyonel; varsayilan UCRETSIZ/ACIK KAYNAK) ---
    parser.add_argument("--llm", action="store_true",
                        help="Tarama bitince LLM ile analiz et: triyaj (yanlis-pozitif "
                             "ayikla) + zafiyet zinciri + oncelik + yonetici ozeti. "
                             "Varsayilan yerel/ucretsiz (Ollama); yoksa sessizce atlanir.")
    parser.add_argument("--llm-provider", default=None,
                        help="LLM saglayici: ollama (yerel/ucretsiz, VARSAYILAN) | "
                             "openai (OpenAI-uyumlu uc: llama.cpp/LM Studio/vLLM/OpenRouter) "
                             "| anthropic (ucretli Claude)")
    parser.add_argument("--llm-model", default=None,
                        help="Model. ollama: llama3.1/qwen2.5/mistral/deepseek-r1 (once "
                             "'ollama pull'). anthropic: claude-opus-5/claude-haiku-4-5")
    parser.add_argument("--llm-base-url", default=None,
                        help="ollama/openai uc adresi (or. http://localhost:11434 veya "
                             "http://localhost:8080/v1 veya https://openrouter.ai/api/v1)")
    parser.add_argument("--llm-effort", default=None,
                        help="Sadece anthropic: low|medium|high|xhigh|max (varsayilan low)")
    parser.add_argument("--llm-max-findings", type=int, default=None,
                        help="LLM'e gonderilecek azami bulgu (varsayilan 40; kaynak siniri)")
    args = parser.parse_args(argv)

    if args.list_checks:
        print("Mevcut kontroller:")
        for c in all_checks():
            print("  {id:<12} {name}".format(id=c.id, name=c.name))
        return 0

    demo_server = None
    verify_tls = not args.insecure

    # --- Hedef ve kapsam belirleme ---
    if args.demo:
        target = DEMO_URL
        scope = Scope(["127.0.0.1", "localhost"])
        assume_yes = True  # dahili hedef; sahiplik bariz
        verify_tls = False
        print("DEMO modu: dahili zafiyetli hedef baslatiliyor ("+DEMO_URL+") ...")
        demo_server = _start_demo_target()
    else:
        if not args.target:
            parser.error("Hedef URL gerekli (veya --demo kullanin).")
        target = args.target
        if "://" not in target:
            target = "http://" + target
        # Kapsam: --scope + --scope-file (+ varsayilan scope.txt)
        patterns = list(args.scope)
        scope_file = args.scope_file
        import os
        if scope_file is None and os.path.exists("scope.txt"):
            scope_file = "scope.txt"
        if scope_file:
            try:
                fscope = Scope.from_file(scope_file)
                patterns.extend(fscope.patterns)
            except FileNotFoundError as exc:
                print("HATA: " + str(exc))
                return 2
        scope = Scope(patterns)
        if scope.is_empty():
            print("HATA: Kapsam bos. En az bir --scope HOST verin ya da scope.txt "
                  "olusturun. Etik kural: yalnizca yetkiniz olan hedefi tarayin.")
            return 2
        # Hedef host kapsamda mi?
        host = urlparse(target).hostname or ""
        if not scope.contains_host(host):
            print("HATA: Hedef host '" + host + "' kapsam disi. Kapsam: "
                  + scope.describe())
            return 2

    # --- Yetki onayi ---
    try:
        confirm_authorization(scope, target, assume_yes=args.i_am_authorized or
                              (args.demo))
    except AuthorizationError as exc:
        print(str(exc))
        return 3

    # --- Istemci ---
    client = Client(scope, delay=args.delay, timeout=args.timeout,
                    verify_tls=verify_tls)

    # --- Kimlik dogrulama (opsiyonel) ---
    auth = AuthConfig(cookie=args.cookie, login_url=args.login_url,
                      login_data=args.login_data, check_url=args.login_check_url,
                      indicator=args.logged_in_indicator)
    if auth.enabled():
        try:
            status = apply_auth(client, auth)
            print("Kimlik dogrulama: " + status)
        except Exception as exc:  # noqa: BLE001
            print("HATA (kimlik dogrulama): " + str(exc))
            if demo_server is not None:
                demo_server.shutdown()
            return 5

    # --- OOB dinleyici (kor SSRF/XXE icin) ---
    oob = None
    if not args.no_oob:
        try:
            oob = OOBListener(host=args.oob_host, port=args.oob_port).start()
            print("OOB dinleyici: http://{h}:{p}/ (kor SSRF/XXE tespiti acik)".format(
                h=oob.host, p=oob.port))
        except Exception as exc:  # noqa: BLE001
            print("Uyari: OOB dinleyici baslatilamadi (" + str(exc) +
                  "); kor SSRF/XXE atlanacak.")
            oob = None

    # --- Kontroller ---
    checks = _select_checks(args.only, args.skip)
    if args.xml_endpoint:
        for c in checks:
            if isinstance(c, XxeCheck):
                c.extra = list(args.xml_endpoint)
    # --- Ice aktarilan endpoint'ler (endpoints / openapi / har) ---
    extra_points = []
    try:
        from scanner import ingest
        if args.endpoints:
            extra_points += ingest.from_endpoints(args.endpoints, target)
        if args.openapi:
            extra_points += ingest.from_openapi(args.openapi, target)
        if args.har:
            extra_points += ingest.from_har(args.har, target)
            # HAR'daki oturum cerezlerini yukle -> authenticated IDOR/tarama
            har_cookies = ingest.cookies_from_har(args.har, target)
            for _k, _v in har_cookies.items():
                client.session.cookies.set(_k, _v)
            if har_cookies:
                print("HAR'dan {n} oturum cerezi yuklendi (authenticated tarama).".format(
                    n=len(har_cookies)))
        if extra_points:
            print("Ice aktarilan endpoint noktalari: " + str(len(extra_points)))
    except Exception as exc:  # noqa: BLE001
        print("Uyari: endpoint ice aktarma hatasi: " + str(exc))

    print("\nTarama basliyor. Kontroller: " + ", ".join(c.id for c in checks))
    t0 = time.perf_counter()
    try:
        browser_cookies = {c.name: c.value for c in client.session.cookies}
        result = run_scan(client, target, checks=checks,
                          max_pages=args.max_pages, max_depth=args.max_depth,
                          oob=oob, extra_points=extra_points,
                          discover_js=not args.no_js_discovery,
                          browser=args.browser, browser_cookies=browser_cookies,
                          verify=args.verify, progress=_progress)
    except OutOfScopeError as exc:
        print("Tarama durduruldu (kapsam): " + str(exc))
        return 4
    finally:
        if oob is not None:
            oob.stop()
        if demo_server is not None:
            demo_server.shutdown()

    # --- SCA (bagimlilik) taramasi, istenirse ---
    if args.sca:
        from scanner.sca import scan_deps
        dep_findings = scan_deps(args.sca)
        real = [f for f in dep_findings if f.check_id.startswith("sca:")]
        print("SCA: +{n} bagimlilik bulgusu".format(n=len(real)))
        result.findings.extend(dep_findings)
        result.findings.sort(key=lambda f: f.sort_key())

    # --- LLM analist katmani (opsiyonel) ---
    if args.llm:
        from scanner.llm import LLMConfig, analyze, is_available
        cfg = LLMConfig.from_env(enabled=True, provider=args.llm_provider,
                                 model=args.llm_model, base_url=args.llm_base_url,
                                 effort=args.llm_effort,
                                 max_findings=args.llm_max_findings)
        reason = is_available(cfg)
        if reason:
            print("\nLLM analiz atlandi: " + reason)
        else:
            print("\nLLM analiz calisiyor (" + cfg.model + ") ...")
            analysis = analyze(result, cfg, progress=_progress)
            result.llm_analysis = analysis
            if not analysis.ok():
                print("LLM analiz basarisiz: " + analysis.error)

    dt = time.perf_counter() - t0
    print("\n" + to_console(result))
    print("\nSure: {:.1f}s".format(dt))

    if args.sarif:
        with open(args.sarif, "w", encoding="utf-8") as fh:
            fh.write(to_sarif(result))
        print("SARIF rapor yazildi: " + args.sarif)
    if args.html:
        with open(args.html, "w", encoding="utf-8") as fh:
            fh.write(to_html(result))
        print("HTML rapor yazildi: " + args.html)
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            fh.write(to_json(result))
        print("JSON rapor yazildi: " + args.json)

    # Cikis kodu: kritik/yuksek bulgu varsa 1 (CI icin faydali).
    high = sum(1 for f in result.findings if f.severity in ("Critical", "High"))
    return 1 if high else 0


if __name__ == "__main__":
    raise SystemExit(main())
