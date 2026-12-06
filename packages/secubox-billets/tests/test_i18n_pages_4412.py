# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4412 (bêta 3, lot F8) — pages Jinja de Billets traduites côté serveur.

Complétude des catalogues, rendu de chaque gabarit dans chaque langue, échappement conservé, aucun script ajouté,
CSP inchangée, `Vary` posé, français par défaut (sans en-tête de langue, la page est identique à avant)."""
import json
import re
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest
import pytest_asyncio
from fastapi.templating import Jinja2Templates
from jinja2 import ChainableUndefined

from api import i18n_pages
from api.main import create_app
from api.seed import seed_billets

API = Path(__file__).resolve().parents[1] / "api"
TPL = API / "templates"
CAT = API / "i18n"
COMPLETES = ("en-US", "de-DE", "es-ES", "it-IT")
APPEL = re.compile(r'\bt\(\s*"([A-Za-z0-9_.\-]+)"\s*,\s*"([^"]*)"')
VAR = re.compile(r"\{(\w+)\}")


def _cles():
    out = {}
    for p in sorted(TPL.glob("*.html")):
        for k, fr in APPEL.findall(p.read_text(encoding="utf-8")):
            assert out.get(k, fr) == fr, f"clé {k} : deux textes français"
            out[k] = fr
    return out


def _cat(lg):
    return json.loads((CAT / f"{lg}.json").read_text(encoding="utf-8"))


def test_gabarits_marques():
    assert len(_cles()) >= 150


@pytest.mark.parametrize("lg", COMPLETES)
def test_catalogues_complets(lg):
    cles, d, en = _cles(), _cat(lg), _cat("en-US")
    assert set(d) == set(cles) == set(en), set(cles) ^ set(d)
    for k, v in d.items():
        assert isinstance(v, str) and v.strip(), k
        assert set(VAR.findall(v)) == set(VAR.findall(cles[k])), k


def test_en_gb_surcharge_partielle():
    gb, en = _cat("en-GB"), _cat("en-US")
    assert set(gb) <= set(en)
    assert all(set(VAR.findall(v)) == set(VAR.findall(en[k])) for k, v in gb.items())


def _requete(lang):
    entetes = {"accept-language": lang} if lang else {}
    return SimpleNamespace(headers=entetes, state=SimpleNamespace(), query_params={}, url_for=lambda *a, **k: "/")


def _env():
    tp = Jinja2Templates(directory=str(TPL))
    i18n_pages.installer(tp)
    tp.env.undefined = ChainableUndefined
    return tp.env


PAGES = ["feed.html", "billet.html", "billet_communique.html", "micro.html", "admin_login.html", "admin_dash.html",
         "admin_edit.html", "admin_comments.html", "admin_override.html"]
BILLET = {"slug": "s", "title": None, "media": [], "fiche": None, "embed_is_video": False, "style": "default",
          "published_at": "2026-12-06T10:00:00Z", "cat": "x", "share": None, "summary": "", "diapos": []}


def _contexte(lg):
    return {"request": _requete(lg), "site_title": "B", "tagline": "t", "billets": [], "billet": BILLET, "comments": [],
            "pending": [], "author": {"username": "gk"}, "media": [], "total": 3, "error": "bad", "csrf": "c", "flash": "ok"}


@pytest.mark.parametrize("lg", [None, "de-DE", "en-GB,en;q=0.8", "es-ES", "it-IT", "xx-YY"])
@pytest.mark.parametrize("page", PAGES)
def test_rendu_de_chaque_page(page, lg):
    html = _env().get_template(page).render(**_contexte(lg))
    assert "{n}" not in html and "{err}" not in html and "{ref}" not in html and "{chemin}" not in html
    source = (TPL / page).read_text(encoding="utf-8")
    fr = _env().get_template(page).render(**_contexte(None))
    assert html.count("<script") == fr.count("<script"), "la langue n'ajoute aucun script"
    if page != "micro.html" and "<html" in source:
        attendu = {None: "fr", "xx-YY": "fr"}.get(lg, (lg or "fr")[:2])
        assert f'<html lang="{attendu}"' in html


def test_allemand_servi_et_francais_par_defaut():
    env = _env()
    de = env.get_template("admin_login.html").render(**_contexte("de-DE"))
    fr = env.get_template("admin_login.html").render(**_contexte(None))
    assert "Anmelden" in de and "Se connecter" not in de
    assert "Se connecter" in fr and "Ungültige Anmeldedaten" not in fr


def test_echappement_conserve(monkeypatch):
    """Une traduction n'est jamais du HTML : l'échappement automatique s'applique au texte rendu."""
    monkeypatch.setattr(i18n_pages._T.catalogue, "_cache", {"de-DE": {"admin.utilisateur": '<img src=x onerror=1>"'}})
    html = _env().get_template("admin_login.html").render(**_contexte("de-DE"))
    assert "<img src=x" not in html and "&lt;img src=x" in html


def test_confirmation_js_sure(monkeypatch):
    """Le texte de confirmation passe par tojson|forceescape : une apostrophe ou un guillemet ne casse ni l'attribut ni le JS."""
    monkeypatch.setattr(i18n_pages._T.catalogue, "_cache", {"it-IT": {"admin.confirmer_suppr": "L'ha \"detto\""}})
    ctx = _contexte("it-IT")
    ctx["billets"] = [{"status": "draft", "id": "1", "slug": "s", "body": "b", "view_count": 0}]
    html = _env().get_template("admin_dash.html").render(**ctx)
    assert 'onsubmit="return confirm(&#34;L\\u0027ha \\&#34;detto\\&#34;&#34;)"' in html


def test_aucun_script_dans_les_gabarits_hors_existants():
    """Liste close des scripts des gabarits, inchangée par la traduction (#4412)."""
    compte = {p.name: p.read_text(encoding="utf-8").count("<script") for p in TPL.glob("*.html")}
    assert {k: v for k, v in compte.items() if v} == {"base.html": 1, "base_vue.html": 3, "feed.html": 2, "micro.html": 3}


def test_identifiants_non_traduits():
    for lg in COMPLETES:
        d = _cat(lg)
        assert "/etc/secubox/secrets/billets" not in json.dumps(d)
        assert all("billets_csrf" not in v and "/admin" not in v for v in d.values())


@pytest_asyncio.fixture
async def client(conn):
    app = create_app(conn)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t") as c:
        yield c


async def test_fil_public_en_allemand(client, conn):
    await seed_billets(conn)
    fr = await client.get("/")
    de = await client.get("/", headers={"Accept-Language": "de-DE,de;q=0.9"})
    assert fr.status_code == de.status_code == 200
    assert "Fil immersif" in fr.text and "Immersiver Feed" in de.text and '<html lang="de"' in de.text
    assert fr.headers["Content-Security-Policy"] == de.headers["Content-Security-Policy"]
    assert "Accept-Language" in de.headers["Vary"]


async def test_entete_x_sbx_lang(client):
    r = await client.get("/", headers={"X-SBX-Lang": "es-ES", "Accept-Language": "de-DE"})
    assert "Hilo inmersivo" in r.text


def test_repli_de_langue_journalise_4430(caplog, monkeypatch):
    """#4430 : une panne de langue_requete replie sur fr-FR ET le trace (jamais silencieux)."""
    import logging

    m = i18n_pages

    def panne(_r):
        raise RuntimeError("profil illisible")

    monkeypatch.setattr(m, "langue_requete", panne)
    with caplog.at_level(logging.WARNING, logger="secubox.billets.i18n"):
        assert m.langue(SimpleNamespace(state=SimpleNamespace())) == "fr-FR"
    assert "profil illisible" in caplog.text
