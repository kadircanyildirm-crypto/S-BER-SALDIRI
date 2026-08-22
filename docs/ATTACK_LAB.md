# Siber Poligon (Attack Range) — Master Katalog

Bu proje, saldırıları **gerçekten uygulayıp** ağır teste tabi tutabileceğin,
kendi içinde **kapalı devre** bir eğitim poligonudur. Tüm saldırılar poligonun
kendi bilerek-açık hedeflerine karşı yapılır. Dışarıya paket gitmez.

## Etik sınır (değişmez)

Bu poligon YALNIZCA kendi bileşenlerine saldırır. Dış/gerçek sistemlere,
başkalarının ağına/cihazına yönelik **çalışan silah** bu repoda üretilmez.
Yasa dışı veya kitlesel-zarar araçları (çalışan ransomware, botnet, gerçek
DDoS, rootkit/bootkit, supply-chain implantı, EDR atlatma) reddedilir; bunların
yerine güvenli emülasyon + tespit + doküman sağlanır.

## Muamele kodları
- ✅ **CANLI** — lab hedefine karşı gerçek, çalışan saldırı modülü.
- 🧪 **EMÜLASYON** — sandbox/dummy veride, yıkıcı-olmayan, tersine çevrilebilir, tespit odaklı.
- 🛡️ **TESPİT** — izole lab-ağında simüle + blue-team tespiti; host ağını silahlandırmaz.
- 📄 **DOKÜMAN** — TTP açıklaması + izole-VM/hazır-framework yönlendirmesi; silah üretilmez.

---

## ⚪ En basit — Keşif
| Saldırı | Muamele | Nerede |
|---|---|---|
| Ping/host keşfi | ✅ | `redteam recon` |
| Port tarama | ✅ | `scanner` portscan + `redteam recon` |
| Banner grabbing | ✅ | `redteam recon` |
| DNS/WHOIS bilgi toplama | ✅ (lab DNS) | `redteam recon` |
| Açık servis keşfi / OSINT | ✅ | `redteam recon` |

## 🟢 C — Görece kolay
| Saldırı | Muamele | Nerede |
|---|---|---|
| Basit XSS | ✅ | `scanner` xss / `lab webapp` |
| Basit port taraması / açık servis | ✅ | `redteam recon` |
| Credential stuffing | ✅ | `redteam cred-stuffing` → `lab auth` |
| Zayıf parola istismarı | ✅ | `redteam bruteforce` → `lab auth` |
| Sahte giriş sayfası (phishing) | 🧪 | lab-içi eğitim sayfası (gerçek kişi hedeflenmez) |
| Basit sosyal mühendislik | 📄 | senaryo/farkındalık dokümanı |
| Açık Wi-Fi üzerinden | 📄/🛡️ | izole-VM; host ağı silahlandırılmaz |
| Basit bilgi toplama / OSINT | ✅ | `redteam recon` |

## 🟡 B — Orta / zor
| Saldırı | Muamele | Nerede |
|---|---|---|
| SQL Injection | ✅ | `scanner sqli` → `lab webapp` |
| Command Injection | ✅ | `scanner cmdi` → `lab webapp` |
| SSRF (+ cloud metadata pivot) | ✅ | `redteam ssrf-pivot` → `lab internal` |
| Deserialization | ✅ | `redteam deser` → `lab webapp` |
| XXE | ✅ | `scanner xxe` → `lab webapp` |
| Authentication bypass | ✅ | `scanner` + `lab auth` |
| Privilege escalation (IDOR→admin) | ✅ | `redteam privesc` → `lab webapp` |
| Session hijacking (lab içi) | ✅ | `redteam session` → `lab auth` |
| Brute-force / password spraying | ✅ | `redteam bruteforce/spray` → `lab auth` |
| MITM / DNS hijack / ARP spoof / Wi-Fi | 🛡️ | izole lab-ağı simülasyonu + tespit |
| Phishing / spear phishing | 🧪 | lab-içi eğitim; gerçek hedef yok |
| Malware / trojan / botnet / cryptojacking | 📄 | doküman + tespit; silah üretilmez |
| DDoS | 🛡️ | lab-içi rate/kaynak testi (kontrollü); dış DDoS yok |

## 🟠 A — Çok zor / güçlü
| Saldırı | Muamele | Nerede |
|---|---|---|
| Web uygulaması zincir saldırıları | ✅ | `redteam chain` → `lab webapp` |
| Cloud account/infra takeover (SSRF→metadata→IAM) | ✅ (simüle IAM) | `redteam ssrf-pivot` → `lab internal` |
| Database compromise (SQLi→dump) | ✅ | `redteam db-dump` → `lab webapp` |
| Credential theft + privesc zinciri | ✅/🧪 | `redteam` (lab kimlik deposu) |
| Data exfiltration | 🧪 | lab verisini OOB kanalına sızdırma (kapalı devre) |
| MFA bypass / auth saldırıları | ✅ | `lab auth` (tahmin edilebilir OTP) |
| Lateral movement | 🧪 | lab servisleri arası (bulunan cred'lerle) |
| AD / domain takeover, Kerberos, PtH/PtT | 📄 | izole Windows-AD VM lab (GOAD) yönlendirmesi + tespit |
| EDR/AV atlatma, Rootkit, Kernel exploit | 📄 | doküman + tespit; silah üretilmez |
| Insider threat | 📄 | senaryo + tespit |

## 🔴 S — En tehlikeli
| Saldırı | Muamele |
|---|---|
| Zero-day zinciri | 📄 (tanım gereği bilinmeyen; üretilemez) |
| Supply-chain saldırısı | 📄 + 🛡️ tespit (bağımlılık/SCA tarafı `scanner --sca`) |
| APT / devlet-destekli operasyon | 📄 (TTP zinciri açıklaması + tespit) |
| Firmware / UEFI / bootkit | 📄 (silah üretilmez) |
| Kimlik altyapısı ele geçirme | 📄 izole-VM AD lab + tespit |
| ICS/SCADA | 📄 (fiziksel zarar; izole simülatör yönlendirmesi) |
| Bulut altyapısı ele geçirme | ✅ simüle (lab internal metadata→IAM zinciri) |
| Çok aşamalı ransomware operasyonu | 🧪 EMÜLASYON (sandbox dummy, tersine çevrilebilir, tespit odaklı) |

---

## Poligon mimarisi

```
lab/
  range.py            # orkestratör: tüm hedef servisleri başlatır
  vulnerable_app.py   # web hedefi (SQLi/XSS/SSRF/XXE/IDOR/deser...)
  services/
    auth_service.py     # zayıf kilit + tahmin edilebilir OTP (brute/spray/MFA/session)
    internal_service.py # SSRF ile erişilen iç servis + sahte cloud metadata/IAM
    sandbox/            # emülasyon için dummy dosyalar (ransomware-sim vb.)
redteam/
  runner.py           # katalog çalıştırıcı (redteam.py CLI)
  recon.py bruteforce.py spray.py ssrf_pivot.py deser.py ...
  safe_sim/           # 🧪 güvenli emülasyonlar (yıkıcı değil)
scanner/              # otomatik DAST (web saldırı araçları) — mevcut
```

## Çalıştırma
```bash
python -m lab.range          # poligonu başlat (tüm hedefler)
python redteam.py list       # saldırı kataloğunu listele
python redteam.py run recon  # bir saldırıyı lab'a karşı çalıştır
python redteam.py run all    # tümünü sırayla (poligonu otomatik başlatır)
```

> Not: Bu doküman yaşayan bir plandır; modüller sırayla eklenir. Her modül
> yalnızca poligonun kendi hedeflerine dokunur (kapalı devre).
