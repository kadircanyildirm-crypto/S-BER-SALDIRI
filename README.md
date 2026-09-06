# Etik Web Zafiyet Tarayıcısı (DAST)

Kendi web uygulamandaki **gerçek** güvenlik açıklarını bulup kapatman için bir dinamik uygulama güvenlik test aracı (DAST). Simülasyon değildir: gerçek tespit teknikleri (hata/boolean/zaman-temelli SQLi, yansımalı XSS, OS komut enjeksiyonu, path traversal, open redirect + pasif kontroller) kullanır ve **yıkıcı değildir** (veri silmez, DoS yapmaz).

Paketle birlikte gelen *bilerek açık bırakılmış* hedef uygulama, aracın gerçekten çalıştığını kanıtlamak için bir **kendi kendini test hedefi** olarak kullanılır — `python scan.py --demo`.

---

## ⚠️ Etik & Yasal Sınır — ÖNCE BUNU OKU

Bu araç gerçek hedeflere gerçek testler uygular. Bu gücün tek etik sınırı **yetki**dir:

- **Yalnızca sahibi olduğun veya YAZILI iznin olan sistemleri** tarayabilirsin. Başkasının sistemini izinsiz taramak birçok ülkede **suçtur**.
- Hedef, **kapsam (scope) dosyasında** tanımlı olmak zorundadır. Değilse tek bir istek bile gönderilmez (`OutOfScopeError`) — bu, kütüphane düzeyinde zorlanır (`scanner/http_client.py`).
- Tarama başlamadan **açık yetki onayı** istenir (etkileşimli `yes` veya `--i-am-authorized`).
- Testler yıkıcı değildir; yine de **staging/test ortamında** çalıştırman önerilir.

---

## Kurulum

```bash
pip install -r requirements.txt
```

## Hızlı başlangıç

```bash
# 1) Önce aracın gerçekten bulgu ürettiğini kendi gözünle gör (dahili hedef):
python scan.py --demo --html rapor.html

# 2) Sonra kendi uygulamana çevir:
python scan.py https://uygulamam.example --scope uygulamam.example --i-am-authorized
python scan.py https://uygulamam.example --scope-file scope.txt --html rapor.html --json rapor.json
python scan.py http://127.0.0.1:8000 --scope 127.0.0.1 --insecure
```

`--demo` çıktısı (bu makinede gerçekten çalıştırıldı): **23 bulgu** — 1 Critical (komut enjeksiyonu, gerçek 5.1s gecikme), 11 High (SQLi + XSS + path traversal — gerçek `win.ini` okundu), 6 Medium, 3 Low, 2 Info.

## Siber Poligon (kapalı devre eğitim ortamı)

Saldırı tekniklerini **gerçekten uygulayıp** teste tabi tutabileceğin, kendi
içinde kapalı bir poligon. Bilerek-açık hedef servisler (`lab/`) + bunlara karşı
çalışan egzersiz modülleri (`redteam/`). Her şey `127.0.0.1`'de; dış sisteme
dokunmaz. Kapsam ve tam katalog: [`docs/ATTACK_LAB.md`](docs/ATTACK_LAB.md).

```bash
python -m lab.range          # poligonu başlat (webapp:5000, auth:5001, internal:5002)
python redteam.py list       # egzersiz kataloğunu listele
python redteam.py run all    # tümünü çalıştır (poligonu otomatik başlatır)
python redteam.py run ssrf-pivot   # tek modül
```

Hedefler: `webapp` (SQLi/XSS/SSRF/XXE/IDOR/deserialization), `auth` (zayıf
kilit + tahmin edilebilir OTP/oturum → brute/spray/stuffing/MFA/session), `internal`
(SSRF ile erişilen iç servis + sahte cloud-metadata/IAM → SSRF pivot zinciri).

> Etik: Poligon yalnızca kendi hedeflerine karşı çalışır. Yıkıcı/kitlesel-zarar
> teknikleri için çalışan araç üretilmez; onlar `docs/ATTACK_LAB.md`'de tespit/
> savunma ve izole-VM yönlendirmesi olarak ele alınır.

## Testler

Aracın **gerçekten** zafiyet bulduğunu simülasyonla değil, kendi bilerek-açık
hedeflerine karşı çalışan bir `pytest` suiti kanıtlar (79 test): **44 DAST
kontrolünün tamamı** en az bir gerçek pozitifle test edilir (ana demo hedefi +
`lab/coverage_targets.py` kapsam hedefi), SAST kuralları bilinen tehlikeli
desenleri yakalayıp temiz kodda yanlış-pozitif vermemeli, 10 poligon modülü
hedefe ulaşmalı, ve **kapsam kilidi** kapsam-dışı isteği engellemeli.

```bash
pip install -r requirements-dev.txt
pytest                    # tümü (79 test; sunucuları kapalı-devre ayağa kaldırır)
pytest -m "not slow"      # hızlı alt küme (60 test; zaman-temelli check'leri atlar)
```

Tüm sunucular `127.0.0.1`'de efemeral portta başlar; dış sisteme dokunulmaz.

## Genişletilmiş kontroller (yetkili test + savunma/dayanıklılık)

Temel 36 kontrole ek olarak, yalnızca **sahibi olduğun / yazılı iznin olan**
hedeflerde çalışacak şekilde 8 kontrol daha eklendi (aynı kapsam + yetki kilidi
altında). Bunların bir kısmı saldırı-değerlendirmesi, bir kısmı ise "**saldırı
gelse hedef ne kadar dayanır/savunur?**" sorusuna bakan **savunma** kontrolüdür.
Hiçbiri yıkıcı değildir (flood/veri-silme/kötü amaçlı yük üretmez).

| id | Ne yapar | Tür |
|----|----------|-----|
| `graphql_injection` | GraphQL argüman enjeksiyonu (DB hata sızıntısı), alan önerisiyle şema sızması, sınırsız batch | Saldırı-değerlendirme |
| `takeover` | Sahipsiz servis parmak izi + devralmaya-yatkın dangling CNAME (subdomain takeover) | Saldırı-değerlendirme |
| `websocket` | `ws://` (şifresiz) kullanımı + CSWSH (Origin doğrulaması) duruşu | Saldırı-değerlendirme |
| `race` | Durum-değiştiren uçlara kontrollü küçük eş-zamanlı demet → olası TOCTOU penceresi | Saldırı-değerlendirme |
| `cve_assess` | Sürüm başlıklarından bilinen zafiyetli/EOL bileşen eşleştirme (CVE; **sömürü yok**) | Saldırı-değerlendirme |
| `dos_resilience` | Küçük, sabit-sınırlı demetle rate-limit ölçümü → DoS/kaba-kuvvete dayanıklılık | **Savunma** |
| `defense_posture` | Kısıtsız dosya-yükleme (malware) + izlenebilirlik/korelasyon başlığı (tespit/adli iz) | **Savunma** |
| `email_auth` | DNS'ten SPF / DKIM / DMARC → e-posta spoofing / phishing savunması | **Savunma** |

> **Etik sınır korunur:** DoS/DDoS, fidye yazılımı/malware, kitlesel hedefleme,
> tespit-atlatma (evasion) ve phishing **saldırı aracı olarak üretilmez**. Bu
> tehditler yukarıdaki `dos_resilience` / `defense_posture` / `email_auth`
> kontrollerinde **savunma/dayanıklılık ölçümü** olarak ele alınır. Ağ/binary
> exploit, kablosuz, mobil/APK ve bulut-config denetimi bu web aracının kapsamı
> dışındadır (ayrı araçlar/altyapı gerektirir).

## LLM analist katmanı (opsiyonel · varsayılan ÜCRETSIZ/AÇIK KAYNAK)

Strix gibi araçlar LLM'i **taramayı sürükleyen otonom ajan** olarak kullanır ve
bol token/para yakar. Buradaki yaklaşım tam tersidir: ağır işi (payload, tespit)
**bedava/deterministik** kontroller yapar; LLM yalnızca tarama **bittikten
sonra**, kendi güçlü olduğu işe girer. Varsayılan olarak **yerel, ücretsiz, açık
kaynak** modellerle (Ollama) çalışır — hiçbir API parası ödemeden.

`--llm` verildiğinde tek bir çağrıda şunlar üretilir:

- **Triyaj** — yalnızca *belirsiz* (`Olası`) bulgular için gerçek-pozitif /
  yanlış-pozitif kararı (kesin bulgular LLM'i atlar → kaynak tasarrufu).
- **Zafiyet zinciri** — ayrı bulguları birleştirip saldırı senaryosu / kill-chain
  (ör. zayıf JWT + IDOR → hesap devralma).
- **Öncelik** — gerçek-dünya sömürülebilirliğine göre sıralama.
- **Yönetici özeti** — 2–3 cümlelik Türkçe risk özeti.

Sonuç konsol + HTML + JSON raporlarına gömülür; token kullanımı da yazdırılır
(yerel modelde **ücretsiz**, ücretli sağlayıcıda tahmini maliyet).

### Ücretsiz yol — Ollama (yerel, açık kaynak; önerilen)

```bash
# 1) Ollama'yi kur:  https://ollama.com
# 2) Ucretsiz bir acik kaynak model indir (birini sec):
ollama pull llama3.1          # veya: qwen2.5 · mistral · deepseek-r1 · gemma2
# 3) Tara + analiz et (ekstra Python paketi GEREKMEZ):
python scan.py --demo --llm --html rapor.html
python scan.py --demo --llm --llm-model qwen2.5
```

### OpenAI-uyumlu uç (llama.cpp · LM Studio · vLLM · LocalAI · OpenRouter)

```bash
# Yerel OpenAI-uyumlu sunucu:
python scan.py --demo --llm --llm-provider openai \
  --llm-base-url http://localhost:8080/v1 --llm-model qwen2.5
# OpenRouter'in ucretsiz modelleri (anahtar: $SCANNER_LLM_API_KEY / $OPENAI_API_KEY):
python scan.py --demo --llm --llm-provider openai \
  --llm-base-url https://openrouter.ai/api/v1 --llm-model meta-llama/llama-3.1-8b-instruct:free
```

### (Opsiyonel) Ücretli Claude API

```bash
pip install anthropic
export ANTHROPIC_API_KEY=sk-ant-...     # PowerShell: $env:ANTHROPIC_API_KEY="..."
python scan.py --demo --llm --llm-provider anthropic --llm-model claude-opus-5
```

| Seçenek | Ne yapar |
|---|---|
| `--llm` | LLM analistini aç |
| `--llm-provider` | `ollama` (yerel/ücretsiz, **varsayılan**) · `openai` (OpenAI-uyumlu uç) · `anthropic` (ücretli) |
| `--llm-model` | Model adı (ollama: `llama3.1`/`qwen2.5`/… · anthropic: `claude-opus-5`/`claude-haiku-4-5`) |
| `--llm-base-url` | ollama/openai uç adresi (ör. `http://localhost:11434`, `.../v1`) |
| `--llm-effort` | Sadece anthropic: `low`\|`medium`\|`high`\|`xhigh`\|`max` (varsayılan `low`) |
| `--llm-max-findings` | LLM'e gönderilecek azami bulgu (varsayılan 40) |

**Kaynak/token'ı kısan mekanizmalar:** bulgular kompakt bir "digest"e indirgenir
(ham HTTP gövdesi gönderilmez, kanıt/URL kırpılır) · yalnızca belirsiz bulgular
triyaja gider · **tek çağrı** · **structured output** (JSON şeması) ile kısa/kesin
cevap · gönderilen bulgu sayısı `--llm-max-findings` ile üst-sınırlı. (Ücretli
Claude yolunda ayrıca sabit sistem istemi **prompt caching** ile ~%90 ucuzlar.)

> **Tamamen opsiyonel ve güvenli:** sağlayıcı kurulu/erişilebilir değilse analiz
> **sessizce atlanır**, tarama aynen çalışır. LLM katmanı hedefe istek göndermez,
> exploit üretmez — sadece mevcut bulguları yorumlar. Ortam değişkenleri:
> `SCANNER_LLM_PROVIDER`, `SCANNER_LLM_MODEL`, `SCANNER_LLM_BASE_URL`,
> `SCANNER_LLM_API_KEY`, `SCANNER_LLM_EFFORT`.

## İki mod: SAST (kaynak kod) + DAST (çalışan uygulama)

Bir GitHub repon varsa **iki tamamlayıcı yol** var:

| | **SAST** (`sast.py`) | **DAST** (`scan.py`) |
|---|---|---|
| Ne tarar? | Kaynak **kodu** (çalıştırmadan) | **Çalışan** uygulamayı (URL) |
| Girdi | Klasör yolu veya git URL | Canlı URL + kapsam |
| Bulur | Tehlikeli kod desenleri, sabit sırlar | Gerçekten sömürülebilir açıklar |
| Yanlış-pozitif | Daha fazla (desen-tabanlı, "Olası") | Daha az (çalışırken doğrular) |

En iyisi **ikisini birlikte** kullanmak: SAST kodda işaret eder, DAST çalışırken doğrular.

### SAST — repoyu doğrudan tara

```bash
python sast.py .                                   # bulunduğun klasör
python sast.py C:/yol/projem                        # yerel klasör
python sast.py https://github.com/kullanici/repo    # klonlayıp tarar
python sast.py . --min-severity High --html sast_rapor.html --json sast_rapor.json
```

Kapsadığı sınıflar: SQLi, komut enjeksiyonu, SSTI, XSS, deserialization, XXE, SSRF,
path traversal, zayıf kripto, TLS-doğrulama-kapalı, CORS `*`, CSRF-kapalı, DEBUG-açık,
ve **sabit kodlanmış sırlar** (AWS anahtarı, özel anahtar, parola/token).

### İki modu birlikte çalıştırma (tipik akış)

```bash
# 1) Kodu tara (repo)
python sast.py https://github.com/kullanici/repo --html sast.html
# 2) Uygulamayı localhost'ta çalıştır (senin komutun), ör: flask run / npm start
# 3) Çalışan uygulamayı tara
python scan.py http://127.0.0.1:8000 --scope 127.0.0.1 --i-am-authorized --html dast.html
```

## SPA / API endpoint keşfi (JS · OpenAPI · HAR)

Klasik crawler, JavaScript ile çağrılan API uçlarını göremez (modern SPA'ların
en büyük kör noktası). Tarayıcı bunu 4 kaynaktan kapatır:

```bash
# 1) JS bundle'larından otomatik (varsayılan AÇIK) — fetch/axios/XHR URL'leri
python scan.py http://localhost:8000 --scope 127.0.0.1 --i-am-authorized
#    -> "JS kesfi: +34 API enjeksiyon noktasi" gibi

# 2) Elle endpoint listesi (METHOD /path?x=1 [json body])
python scan.py <url> --scope <host> --i-am-authorized --endpoints api.txt

# 3) OpenAPI 3 / Swagger 2 spec
python scan.py <url> --scope <host> --i-am-authorized --openapi spec.json

# 4) Tarayıcı DevTools HAR kaydı (SPA için en pratik: gez → HAR indir → besle)
python scan.py <url> --scope <host> --i-am-authorized --har capture.har

#    JS keşfini kapatmak için: --no-js-discovery
```

`api.txt` örneği:
```
GET  /api/anime/search?q=test&page=1
POST /api/user/rating {"anime_id":"1","score":"5"}
DELETE /api/user/watchlist/1
```

Keşfedilen uçlar **JSON gövde** ile test edilir (modern API'ler form değil JSON
kullanır) ve **tüm aktif check'lere** (SQLi/XSS/SSRF/…) beslenir. Kapsam dışı
host'lar (HAR'daki üçüncü-taraf çağrılar dahil) otomatik elenir.

> **HAR ile IDOR otomasyonu:** `--har`, HAR'daki **oturum çerezlerini** de yükler —
> yani tarayıcı senin oturumunla "giriş yapmış" olur. `idor_auto` kontrolü,
> path/param ID'lerini (`/api/user/123`, `?id=123`) sistematik değiştirip
> **taban/komşu/geçersiz** farkına bakarak yetkisiz nesne erişimini otomatik test
> eder (yalnızca kullanıcıya-özel kaynaklarda → düşük yanlış-pozitif).

### Gerçek tarayıcı (headless Chromium) — `--browser`

Statik JS analizinin ötesinde: sayfayı **gerçekten çalıştırır**, SPA'nın ürettiği
tüm runtime isteklerini (fetch/XHR, method + gövde) yakalar. Canlı bir SPA'da
**200+ gerçek istek** yakalayıp test edilebilir uçlara çevirir.

```bash
# Bir kez kurulum (opsiyonel, ~130 MB):
pip install playwright && python -m playwright install chromium

# Sonra:
python scan.py http://localhost:8000 --scope 127.0.0.1 --i-am-authorized --browser
```

Oturum çerezleri (`--cookie`/`--login`/`--har`) tarayıcı bağlamına da yüklenir →
**authenticated render**. Playwright kurulu değilse `--browser` sessizce atlanır.

## Kapsam (scope) dosyası

`scope.txt.example` dosyasını `scope.txt` olarak kopyalayıp yetkin olan hedefleri yaz:

```
uygulamam.example
*.uygulamam.example
127.0.0.1
```

`scope.txt` mevcutsa otomatik yüklenir. `*.example.com` alt alan adlarını kapsar.

---

## Seçenekler

| Seçenek | Açıklama |
|---|---|
| `--scope HOST` | Kapsama host/kalıp ekle (çok kez verilebilir) |
| `--scope-file DOSYA` | Kapsamı dosyadan yükle (varsayılan: `scope.txt`) |
| `--i-am-authorized` | Yetki onayını etkileşimsiz ver (CI için) |
| `--only ID[,ID]` | Sadece bu kontrolleri çalıştır |
| `--skip ID[,ID]` | Bu kontrolleri atla |
| `--delay SANIYE` | İstekler arası gecikme (varsayılan `0.3`) |
| `--max-pages N` / `--max-depth N` | Gezinme sınırları |
| `--insecure` | TLS doğrulamasını kapat (self-signed lab için) |
| `--html DOSYA` / `--json DOSYA` | Rapor çıktısı |
| `--sarif DOSYA` | SARIF çıktısı (GitHub code-scanning / CI) |
| `--sca KLASÖR` | Bağımlılık zafiyet taraması (npm/pip audit) — tek rapora katılır |
| `--endpoints / --openapi / --har` | SPA/API endpoint içe aktarma (bkz. yukarısı) |
| `--browser` | Headless Chromium ile JS-render + gerçek istek yakalama (Playwright) |
| `--verify` | Adversarial doğrulama: aktif bulguları 2. turda test et, tekrar etmeyeni ele |
| `--list-checks` | Kontrolleri listele |

Çıkış kodu: Critical/High bulgu varsa `1` (CI'da hata olarak yakalanabilir), yoksa `0`.

---

## Kapsanan kontroller (36)

| ID | Kontrol | Teknik | CWE |
|---|---|---|---|
| `portscan` | Port Tarama + Banner | TCP connect + banner grab (kapsam içi host) | CWE-200 |
| `dnsrecon` | DNS Bilgi Toplama | A/AAAA/MX/NS/TXT | CWE-200 |
| `techstack` | Teknoloji Parmak İzi | başlık/çerez/gövde imzaları | CWE-200 |
| `forcedbrowse` | Forced Browsing / Yetkisiz Erişim | admin/hassas uç keşfi | CWE-284 |
| `idor` | IDOR / Privilege Escalation | sayısal kimlik değiştirme (query) | CWE-639 |
| `idor_auto` | **IDOR Otomasyonu** | path+param ID, oturumlu, fark-tabanlı | CWE-639 |
| `massassign` | Mass Assignment | role/isAdmin gövdeye enjekte | CWE-915 |
| `protopollution` | Prototype Pollution | `__proto__` prob | CWE-1321 |
| `jwt` | JWT Zafiyet Analizi | alg=none + zayıf secret kırma + exp | CWE-347 |
| `js_secrets` | Frontend Sır Sızıntısı | JS bundle'larında API anahtarı/token | CWE-615 |
| `sqli` | SQL Injection | hata + boolean + zaman-temelli | CWE-89 |
| `cmdi` | OS Command Injection | zaman-temelli (Unix+Windows) + echo | CWE-78 |
| `ssti` | Template Injection (SSTI) | aritmetik değerlendirme (7 motor) | CWE-1336 |
| `nosqli` | NoSQL Injection | hata imzası | CWE-943 |
| `ldapi` | LDAP Injection | hata imzası | CWE-90 |
| `xpathi` | XPath Injection | hata imzası | CWE-643 |
| `xss` | Reflected XSS | yansıma + bağlam analizi | CWE-79 |
| `stored_xss` | Stored XSS | enjekte + ayrı istekte kalıcılık | CWE-79 |
| `lfi` | Path Traversal / LFI | imza eşleşmesi | CWE-22 |
| `openredirect` | Open Redirect | canary + Location/META/JS | CWE-601 |
| `ssrf` | SSRF | **OOB geri-çağrı** (kör) + in-band | CWE-918 |
| `xxe` | XXE | **OOB geri-çağrı** + dosya okuma | CWE-611 |
| `crlf` | CRLF / Response Splitting | başlık enjeksiyonu | CWE-113 |
| `hostheader` | Host Header Injection | sahte Host yansıması | CWE-644 |
| `clickjacking` | Clickjacking | çerçeveleme koruması yok | CWE-1021 |
| `cors` | CORS yanlış yapılandırması | kötü Origin yansıması | CWE-942 |
| `methods` | Riskli HTTP metodları | OPTIONS/Allow + TRACE | CWE-650 |
| `dirlisting` | Dizin Listeleme | autoindex tespiti | CWE-548 |
| `graphql` | GraphQL Introspection | şema sızıntısı | CWE-200 |
| `defaultcreds` | Varsayılan Kimlik Bilgileri | zayıf cred denemesi | CWE-1392 |
| `exposure` | Hassas Dosya İfşası | `.git`, `.env`, yedekler... | CWE-538 |
| `headers` | Güvenlik Başlıkları | CSP/XFO/HSTS... | CWE-693 |
| `cookies` | Çerez Bayrakları | HttpOnly/Secure/SameSite | CWE-1004 |
| `csrf` | CSRF Koruması | token yokluğu | CWE-352 |
| `info` | Bilgi Sızıntısı | stack trace / sürüm | CWE-200/209 |
| `tls` | TLS / HTTPS | sertifika + protokol | CWE-319/295 |

Bu liste **OWASP Top 10**'un tamamına yakınını kapsar.

### Saldırı seviyelerine göre kapsam haritası

Yaygın "saldırı seviyeleri" listesine göre bu aracın durumu:

**✅ Araçta gerçek olarak var** (kendi sistemini yetkiyle test etme formu):
- ⚪ Keşif: ping/host keşfi, port tarama, banner grabbing, DNS/WHOIS, açık servis keşfi, OSINT parmak izi (`portscan`, `dnsrecon`, `techstack`)
- 🟢 C: basit XSS, port taraması, açık servis keşfi, zayıf parola (`defaultcreds`)
- 🟡 B: SQLi, Command Injection, SSRF, Deserialization sınıfı, XXE, auth bypass (`forcedbrowse`), privilege escalation (`idor`), session güvenliği (`cookies`/`csrf`), brute-force (`defaultcreds`)
- 🟠 A (web/erişim tarafı): web uygulaması zincir saldırıları, cloud metadata SSRF (`ssrf`→Critical), database compromise (SQLi ile), broken access control zinciri

**🛡️ Yalnızca savunma/tespit tarafı yapılabilir** (saldırı aracı olarak değil):
- ARP/DNS spoofing, MITM, Wi-Fi saldırıları → ağında bunları **tespit** eden bir izleyici yazılabilir
- Phishing/sahte giriş → phishing **farkındalık/tespit** kontrolü

**⛔ Bu araca çalışan silah olarak eklenmez** (yıkıcı/kitlesel; "kendi uygulamamı tara" formu yok):
- Ransomware, botnet, DDoS, malware/trojan/rootkit, UEFI/bootkit
- Supply-chain saldırısı, APT operasyonu, zero-day zinciri
- EDR/AV atlatma, ICS/SCADA saldırıları

> Bu ayrım keyfi değil: soldaki her madde "sahibi olduğun sistemin açığını bul ve kapat" işine yarar; sağdaki maddeler ise başkalarına/altyapıya zarar veren saldırı araçlarının kendisidir. Sertleştirme/savunma tarafını istersen ayrıca yaparım. Her bulgu; kanıt, elle tekrar için `curl` komutu, CWE ve **düzeltme (remediation)** notu ile gelir.

### Kimlik doğrulamalı tarama (korumalı sayfalar)

Çoğu gerçek uygulamada asıl açıklar giriş sonrasındadır. İki yol:

```bash
# A) Hazır çerezle (tarayıcından kopyala):
python scan.py https://app.example --scope app.example --i-am-authorized \
  --cookie "session=eyJ...; csrftoken=abc"

# B) Form-login ile (oturum otomatik açılır ve DOĞRULANIR):
python scan.py https://app.example --scope app.example --i-am-authorized \
  --login-url https://app.example/login \
  --login-data "email=ben@app.example&password=parola" \
  --login-check-url https://app.example/hesabim \
  --logged-in-indicator "Çıkış yap"
```

`--logged-in-indicator`, giriş yapılınca görünen bir metindir; bulunmazsa tarama
yanıltıcı "oturumsuz" sonuç vermemek için **durur**.

### Kör (blind) SSRF / XXE — OOB geri-çağrı

Tarayıcı, kendi küçük bir HTTP dinleyicisini başlatır; hedefe bu adresi
verdirir ve hedef geri ararsa açık kanıtlanır. Yerel/staging için varsayılan
`127.0.0.1` yeterlidir. **Uzak** hedefin geri arayabilmesi için dinleyici
adresi hedeften erişilebilir olmalı:

```bash
python scan.py https://app.example --scope app.example --i-am-authorized \
  --oob-host 203.0.113.10 --oob-port 8000   # hedeften erişilebilir bir adres
# OOB'u tamamen kapatmak için: --no-oob   (kör SSRF/XXE atlanır)
# Ek XML ucu belirtmek için:    --xml-endpoint /api/import
```

---

## Proje yapısı

```
scan.py                      # CLI giriş noktası (yetki kapısı + argümanlar + rapor)
scope.txt.example            # kapsam şablonu
requirements.txt
lab/vulnerable_app.py        # dahili, bilerek açık test hedefi (--demo)
scanner/
  scope.py                   # ETİK KİLİT: yetki + kapsam zorunluluğu
  http_client.py             # kapsam-zorunlu, hız-sınırlı HTTP istemcisi
  auth.py                    # kimlik doğrulamalı tarama (çerez / form-login)
  oob.py                     # OOB geri-çağrı dinleyicisi (kör SSRF/XXE)
  crawler.py                 # hedefi gezip form/parametre keşfi
  engine.py                  # tarama akışı + bulgu birleştirme
  models.py                  # Finding / Page / InjectionPoint
  report.py                  # konsol + JSON + HTML rapor
  checks/
    sql_injection.py  command_injection.py  xss.py  stored_xss.py
    path_traversal.py  open_redirect.py  ssrf.py  xxe.py
    cors.py  http_methods.py  sensitive_files.py
    tls.py  passive.py (headers/cookies/csrf/info)
docs/REMEDIATION.md          # her açık sınıfı için önce/sonra kod örnekleri
```

## Açıkları kapatmak

Her bulgunun `Cozum` alanı ne yapılacağını söyler. Sınıf bazında ayrıntılı, **önce/sonra kod örnekleri** için `docs/REMEDIATION.md` dosyasına bak. Düzelttikten sonra taramayı tekrar çalıştır — hedef temiz olduğunda ilgili bulgu kaybolur (regresyon testi gibi kullanabilirsin).

## Yeni kontrol eklemek

1. `scanner/checks/` altında `Check`'ten türeyen bir sınıf yaz (`id`, `name`, `run(ctx)`).
2. Her istekte `ctx.client`'ı kullan — kapsam zorunluluğu otomatik uygulanır.
3. Sınıfı `scanner/checks/__init__.py` içindeki `all_checks()` listesine ekle.

## Lisans

[MIT](LICENSE) — Copyright (c) 2026 Kadir Can Yildirim.

> Etik kullanim: bu arac yalnizca SAHIBI oldugunuz ya da YAZILI IZNINIZ olan sistemleri test etmek icindir. Detaylar icin yukaridaki "Etik & Yasal Sinir" bolumune bakin.
