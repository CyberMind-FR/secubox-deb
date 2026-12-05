# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""#4336 (bêta 3, épopée #4332) — lot A : chaque webui traduite a ses 5 catalogues, complets et cohérents, et les installe."""
import importlib.util
import json
import re
from pathlib import Path

import pytest

DEPOT = Path(__file__).resolve().parents[1]
LANGUES_COMPLETES = ("en-US", "de-DE", "es-ES", "it-IT")
VAR = re.compile(r"\{(\w+)\}")
# module d'URL -> dossier des pages (relatif au paquet)
LOT_A = {
    "kiosque": "secubox-kiosque/www/kiosque", "companion": "secubox-companion/www/companion",
    "mobile": "secubox-mobile/www/mobile", "status": "secubox-status/www/status", "sbxos": "secubox-sbxos/www",
    "picobrew": "secubox-picobrew/www/picobrew", "mqtt": "secubox-mqtt/www/mqtt", "billets": "secubox-billets/www/billets",
    "threatmesh": "secubox-threatmesh/www/threatmesh", "auth": "secubox-auth/www/auth", "mesh": "secubox-mesh/www/mesh",
    "cdn": "secubox-cdn/www/cdn", "hardening": "secubox-hardening/www/hardening", "repo": "secubox-repo/www/repo",
    "messagerie": "secubox-messagerie/www/messagerie", "dns": "secubox-dns/www/dns",
    "config-advisor": "secubox-config-advisor/www/config-advisor", "backup": "secubox-backup/www/backup",
    "jitsi": "secubox-jitsi/www/jitsi", "pseudo-routeur": "secubox-pseudo-routeur/www/pseudo-routeur",
    "threats": "secubox-threats/www/threats", "routes": "secubox-routes/www/routes", "jellyfin": "secubox-jellyfin/www/jellyfin",
    "radio": "secubox-radio/www/radio", "vm": "secubox-vm/www/vm", "dns-guard": "secubox-dns-guard/www/dns-guard",
    "garde": "secubox-garde/www/garde", "photoprism": "secubox-photoprism/www/photoprism",
}


def _completude():
    s = importlib.util.spec_from_file_location("completude", DEPOT / "scripts" / "i18n-completude.py")
    m = importlib.util.module_from_spec(s)
    s.loader.exec_module(m)
    return m


C = _completude()


def _cat(dossier, langue):
    return json.loads((dossier / "i18n" / f"{langue}.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("module", sorted(LOT_A))
def test_catalogues_complets_et_coherents(module):
    dossier = DEPOT / "packages" / LOT_A[module]
    page = (dossier / "index.html").read_text(encoding="utf-8")
    tout = page + "".join(js.read_text(encoding="utf-8") for js in dossier.glob("*.js"))
    cles = C.cles_page(tout)
    assert len(cles) >= 10, "page à peine marquée"
    assert "/shared/i18n.js" in tout and re.search(r"""charger\(\s*["']%s["']""" % re.escape(module), tout)
    en = _cat(dossier, "en-US")
    for langue in LANGUES_COMPLETES:
        d = _cat(dossier, langue)
        assert set(d) == set(en), langue                       # mêmes clés, dynamiques comprises
        assert set(cles) <= set(d), langue
        for k, v in d.items():
            assert isinstance(v, str) and v.strip(), (langue, k)
            assert set(VAR.findall(v)) == set(VAR.findall(en[k])), (langue, k)
            if cles.get(k):
                assert set(VAR.findall(v)) == set(VAR.findall(cles[k])), (langue, k)
    gb = _cat(dossier, "en-GB")                                # surcharge partielle
    assert set(gb) <= set(en)
    assert all(set(VAR.findall(v)) == set(VAR.findall(en[k])) for k, v in gb.items())


@pytest.mark.parametrize("module", sorted(LOT_A))
def test_catalogues_installes(module):
    paquet = DEPOT / "packages" / LOT_A[module].split("/")[0]
    rules = (paquet / "debian" / "rules").read_text(encoding="utf-8")
    assert "i18n" in rules or re.search(r"cp -r www/(\S*/)?\.? ", rules + " ") or "cp -r www/" in rules


def test_completude_toutes_langues():
    assert C.verifier(DEPOT, None) == []
