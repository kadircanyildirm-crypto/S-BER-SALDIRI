"""
web.py - ETIK SIBER LABORATUVAR WEB KONTROL PANELI (self-hosted).

Aracin tamamini (DAST tarama + SAST + poligon) tarayicidan calistirir; motoru
CLI ile ayni etik omurgayla (scope + yetki onayi) saran bir web uygulamasidir.

Kullanim:
  pip install -r requirements.txt
  python web.py                 # http://127.0.0.1:8787
  python web.py --port 9000

GUVENLIK: Panel varsayilan olarak yalnizca 127.0.0.1'e baglanir. --host ile
disari acmak, tarayiciyi aga acar; yalnizca izole/yetkili bir ortamda yapin.
"""
from __future__ import annotations

import argparse
import sys

# Windows konsollari (cp1254 vb.) icin UTF-8 cikti.
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8")  # Python 3.7+
    except (AttributeError, ValueError):
        pass

from webui.server import create_app


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Etik siber lab web paneli")
    parser.add_argument("--host", default="127.0.0.1",
                        help="Baglanti adresi (varsayilan 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8787)
    parser.add_argument("--debug", action="store_true")
    args = parser.parse_args(argv)

    if args.host not in ("127.0.0.1", "localhost"):
        print("!" * 66)
        print("  UYARI: Panel 127.0.0.1 disinda yayinlaniyor (" + args.host + ").")
        print("  Bu, GERCEK bir tarama aracini aga acar. Yalnizca izole ve")
        print("  yetkili bir ortamda, kendi sorumlulugunuzda yapin.")
        print("!" * 66)

    app = create_app()
    print("Etik Siber Lab paneli: http://{}:{}".format(args.host, args.port))
    print("Durdurmak icin Ctrl+C.")
    app.run(host=args.host, port=args.port, threaded=True, debug=args.debug)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
