# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""#4340 (bêta 3, épopée #4332) — lot B : chaque webui traduite a ses 5 catalogues, complets et cohérents, et les installe."""
import importlib.util
import json
import re
from pathlib import Path

import pytest

DEPOT = Path(__file__).resolve().parents[1]
LANGUES_COMPLETES = ("en-US", "de-DE", "es-ES", "it-IT")
VAR = re.compile(r"\{(\w+)\}")
# module d'URL -> dossier des pages (relatif au paquet)
LOT_B = {
    "qos": "secubox-qos/www/qos",
    "lyrion": "secubox-lyrion/www/lyrion",
    "gitea": "secubox-gitea/www/gitea",
    "interceptor": "secubox-interceptor/www/interceptor",
    "ai-gateway": "secubox-ai-gateway/www/ai-gateway",
    "avatar": "secubox-avatar/www/avatar",
    "wireguard": "secubox-wireguard/www/wireguard",
    "saas-relay": "secubox-saas-relay/www/saas-relay",
    "certs": "secubox-certs/www/certs",
    "assist": "secubox-assist/www/assist",
    "nextcloud": "secubox-nextcloud/www/nextcloud",
    "modem": "secubox-modem/www/modem",
    "grafana": "secubox-courbes/www/grafana",
    "glances": "secubox-courbes/www/glances",
    "cookies": "secubox-cookies/www/cookies",
    "meshtastic": "secubox-meshtastic/www/meshtastic",
    "sentinelle": "secubox-sentinelle-gsm/www/sentinelle",
    "tor": "secubox-tor/www/tor",
    "matrix": "secubox-matrix/www/matrix",
    "ipblock": "secubox-ipblock/www/ipblock",
    "haproxy": "secubox-haproxy/www/haproxy",
    "webfilter": "secubox-webfilter/www/webfilter",
    "netboot": "secubox-netboot/www/netboot",
    "freebox": "secubox-freebox/www/freebox",
    "vault": "secubox-vault/www/vault",
    "portal": "secubox-portal/www/portal",
    "meet": "secubox-meet/www/meet",
    "mirrornet": "secubox-mirrornet/www/mirrornet",
    "voicestudio": "secubox-voicestudio/www/voicestudio",
    "ytsas": "secubox-ytsas/www/ytsas",
    "peertube": "secubox-peertube/www/peertube",
    "mail": "secubox-mail/www/mail",
    "nac": "secubox-nac/www/nac",
    "autoload": "secubox-autoload/www/autoload",
    "eye-remote": "secubox-eye-remote/www/eye-remote",
    "profiles": "secubox-profiles/www/profiles",
    "zia": "secubox-zia/www/zia",
    "media": "secubox-media/www/media",
    "p2p": "secubox-p2p/www/p2p",
    "master-link": "secubox-p2p/www/master-link",
    "metablogizer": "secubox-metablogizer/www/metablogizer",
}


def _completude():
    s = importlib.util.spec_from_file_location("completude", DEPOT / "scripts" / "i18n-completude.py")
    m = importlib.util.module_from_spec(s)
    s.loader.exec_module(m)
    return m


C = _completude()


def _cat(dossier, langue):
    return json.loads((dossier / "i18n" / f"{langue}.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("module", sorted(LOT_B))
def test_catalogues_complets_et_coherents(module):
    dossier = DEPOT / "packages" / LOT_B[module]
    deportees = {DEPOT / "packages" / pg for pg in C.CATALOGUE_DEPORTE}   # catalogue ailleurs (empty-site.html, #4378)
    tout = "".join(p.read_text(encoding="utf-8") for p in dossier.glob("*.html") if p not in deportees) + "".join(js.read_text(encoding="utf-8") for js in dossier.glob("*.js") if js.name != "i18n.js")   # copie locale du mécanisme (#4377)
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


@pytest.mark.parametrize("module", sorted(LOT_B))
def test_catalogues_installes(module):
    paquet = DEPOT / "packages" / LOT_B[module].split("/")[0]
    url = LOT_B[module].split("/www/")[1]
    rules = (paquet / "debian" / "rules").read_text(encoding="utf-8")
    rules += "".join(f.read_text(encoding="utf-8") for f in (paquet / "debian").glob("*install"))
    assert ("i18n" in rules or "cp -r www/" in rules or re.search(r"^www\s", rules, re.M)
            or re.search(r"(cp -r|^)\s*(\$\(CURDIR\)/)?www/%s/(\*|\.)" % re.escape(url), rules, re.M))


def test_completude_toutes_langues():
    assert C.verifier(DEPOT, None) == []


@pytest.mark.parametrize("module", sorted(LOT_B))
def test_pas_de_locale_fr_en_dur(module):
    """Nouveau au lot B : dates et nombres dans la langue active, jamais 'fr-FR' en dur hors repli."""
    dossier = DEPOT / "packages" / LOT_B[module]
    for p in dossier.glob("*.html"):
        for ligne in p.read_text(encoding="utf-8").splitlines():
            if re.search(r"toLocale\w*\(\s*['\"]fr-FR|Intl\.\w+\(\s*['\"]fr-FR", ligne):
                pytest.fail(f"{p.name}: {ligne.strip()[:120]}")
