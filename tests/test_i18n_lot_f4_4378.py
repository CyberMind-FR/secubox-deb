# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""#4378 (bêta 3, épopée #4332) — lot F4 : pages laissées de côté par les lots A-D.

- `secubox-zia/www/zia/micro.html` (+ `voix.js`) : carte /micro du Hall ; Hall et admin servent /shared/ → mécanisme commun,
  catalogue du module `zia`. Les suggestions affichent un libellé traduit mais ENVOIENT la phrase française.
- `secubox-premier-pas/www/premier-pas-maitre/index.html` : page d'administration → catalogue `premier-pas-maitre`.
- `secubox-vault/www/coffre/index.html` : servie par le Hall, CSP `script-src 'self' 'unsafe-inline'` INCHANGÉE ;
  /shared/i18n.js est de la même origine (location /shared/ du Hall) → catalogue `coffre`.
- `secubox-metablogizer/www/metablogizer/empty-site.html` : vhost PUBLIC d'un site vide, sans /shared/. Le vhost généré
  (api/main.py) sert en LECTURE SEULE /shared/i18n.js et le seul catalogue `metablogizer/vide` (motif strict xx-XX).
Pages exclues (justifié) : `secubox-vault/www/pgp/index.html` (aucune interface visible ; ses erreurs sont des CODES
rendus au webmail, qui les présente) ; `secubox-security-posture/www/index.html` (jamais installée par debian/rules).
"""
import importlib.util
import json
import re
from pathlib import Path

import pytest

DEPOT = Path(__file__).resolve().parents[1]
P = DEPOT / "packages"
LANGUES_COMPLETES = ("en-US", "de-DE", "es-ES", "it-IT")
VAR = re.compile(r"\{(\w+)\}")

# module d'URL -> (dossier du catalogue, pages)
LOT = {
    "zia": (P / "secubox-zia/www/zia/i18n", [P / "secubox-zia/www/zia/micro.html", P / "secubox-zia/www/zia/voix.js"]),
    "premier-pas-maitre": (P / "secubox-premier-pas/www/premier-pas-maitre/i18n", [P / "secubox-premier-pas/www/premier-pas-maitre/index.html"]),
    "coffre": (P / "secubox-vault/www/coffre/i18n", [P / "secubox-vault/www/coffre/index.html"]),
    "metablogizer/vide": (P / "secubox-metablogizer/www/metablogizer/vide/i18n", [P / "secubox-metablogizer/www/metablogizer/empty-site.html"]),
}
# clés construites (liste connue dans la page), invisibles au script de complétude
CONSTRUITES = {"premier-pas-maitre": ["pm.etat.nouvelle", "pm.etat.preparee", "pm.st.configuree"]}


def _completude():
    s = importlib.util.spec_from_file_location("completude", DEPOT / "scripts" / "i18n-completude.py")
    m = importlib.util.module_from_spec(s)
    s.loader.exec_module(m)
    return m


C = _completude()


def _cat(module, langue):
    return json.loads((LOT[module][0] / f"{langue}.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("module", sorted(LOT))
def test_catalogues_complets_et_coherents(module):
    tout = "".join(p.read_text(encoding="utf-8") for p in LOT[module][1])
    cles = C.cles_page(tout)
    assert len(cles) >= 10, "page à peine marquée"
    en = _cat(module, "en-US")
    for langue in LANGUES_COMPLETES:
        d = _cat(module, langue)
        assert set(d) == set(en), langue
        assert set(cles) <= set(d), (langue, set(cles) - set(d))
        assert set(CONSTRUITES.get(module, ())) <= set(d), langue
        for k, v in d.items():
            assert isinstance(v, str) and v.strip(), (langue, k)
            assert set(VAR.findall(v)) == set(VAR.findall(en[k])), (langue, k)
            if cles.get(k):
                assert set(VAR.findall(v)) == set(VAR.findall(cles[k])), (langue, k)
    gb = _cat(module, "en-GB")
    assert set(gb) <= set(en)


@pytest.mark.parametrize("module", sorted(LOT))
def test_page_charge_le_mecanisme_commun(module):
    page = LOT[module][1][0].read_text(encoding="utf-8")
    assert '<script src="/shared/i18n.js"></script>' in page
    assert re.search(r'charger\(\s*"%s"' % re.escape(module), page)


def test_site_vide_public_passe_la_langue_sans_profil():
    """#4430 : vhost public, langue explicite (detecter), donc jamais d'appel à /api/v1/auth/langue ni d'envoi du jeton."""
    page = LOT["metablogizer/vide"][1][0].read_text(encoding="utf-8")
    assert 'charger("metablogizer/vide", window.sbxI18n.detecter())' in page
    assert not re.search(r'charger\(\s*"metablogizer/vide"\s*\)', page)


def test_completude_globale_sans_manque():
    assert C.verifier(DEPOT, None) == []


def test_empty_site_controlee_contre_son_catalogue_deporte():
    """Le script de complétude retire empty-site.html du catalogue du panneau et la lit contre metablogizer/vide."""
    assert C.CATALOGUE_DEPORTE["secubox-metablogizer/www/metablogizer/empty-site.html"] == "secubox-metablogizer/www/metablogizer/vide/i18n"


def test_zia_suggestions_envoient_le_francais():
    page = (P / "secubox-zia/www/zia/micro.html").read_text(encoding="utf-8")
    assert "data-m=" in page and "envoie(b.getAttribute('data-m')" in page


def test_coffre_csp_du_hall_inchangee_et_shared_meme_origine():
    hall = (P / "secubox-webos/nginx/hall.vhost.conf").read_text(encoding="utf-8")
    bloc = hall[hall.index("location /coffre/ {"):]
    bloc = bloc[:bloc.index("}")]
    assert ("Content-Security-Policy \"default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; connect-src 'self'; frame-ancestors 'self'; base-uri 'self'; form-action 'none'\"") in bloc
    assert "location /shared/ {" in hall


def _bloc_site_vide():
    src = (P / "secubox-metablogizer/api/main.py").read_text(encoding="utf-8")
    i = src.index("error_page 404 /empty-site.html;")
    return src[src.rindex('config_lines.append(f"""', 0, i):src.index('""")', i)]


def test_vhost_site_vide_ne_sert_que_le_mecanisme_et_son_catalogue():
    b = _bloc_site_vide()
    locs = re.findall(r"location ([^{]+)\{", b)
    assert [x.strip() for x in locs] == ["= /empty-site.html", "= /shared/i18n.js",
                                         '~ "^/metablogizer/vide/i18n/(en-US|en-GB|de-DE|es-ES|it-IT)\\\\.json$"', "/"]
    # #4438 : `root` seulement (liste autorisée de secubox-publishctl), jamais alias ni limit_except.
    assert b.count("{{ root /usr/share/secubox/www; }}") == 2
    assert "alias" not in b and "limit_except" not in b
    assert "location / {{ return 404; }}" in b and "error_page 404 /empty-site.html;" in b


def test_paquets_installent_les_catalogues():
    assert "www/premier-pas-maitre/i18n/*.json" in (P / "secubox-premier-pas/debian/rules").read_text(encoding="utf-8")
    assert "www/coffre/i18n/*.json" in (P / "secubox-vault/debian/rules").read_text(encoding="utf-8")
    # zia et metablogizer copient tout www/ (dont i18n/ et vide/i18n/)
    assert "cp -r www/." in (P / "secubox-zia/debian/rules").read_text(encoding="utf-8")
    assert "cp -r www/metablogizer/." in (P / "secubox-metablogizer/debian/rules").read_text(encoding="utf-8")


def test_exclusions_justifiees():
    pgp = (P / "secubox-vault/www/pgp/index.html").read_text(encoding="utf-8")
    assert "i18n" not in pgp and "<p id=\"etat\" hidden>" in pgp            # aucune interface visible
    regles = (P / "secubox-security-posture/debian/rules").read_text(encoding="utf-8")
    assert "www/index.html" not in regles and "cp -r www/security-posture/*" in regles   # www/index.html jamais installée
