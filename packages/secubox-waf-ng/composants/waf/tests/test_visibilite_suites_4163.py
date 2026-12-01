# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4163 — Suites de la 1re passe gk2 : rotation des interrogations SearXNG, nœuds injoignables, raison des
moteurs muets, repli HTML des applications et origine d'un tdmrep.json sans réserve."""
import json
import math
from datetime import datetime, timedelta, timezone

from .test_visibilite_4160 import FauxClient, reponse_searxng, v  # noqa: F401 — fixture partagée


def _routes(v, n, amont=lambda i: ["10.100.0.%d" % (10 + i), 80]):  # noqa: F811
    v.ROUTES.write_text(json.dumps({f"s{i:02d}.example.org": amont(i) for i in range(n)}))
    return [f"s{i:02d}.example.org" for i in range(n)]


def test_rotation_chaque_site_interroge_en_ceil_n_sur_plafond_passes(v):  # noqa: F811
    sites = _routes(v, 7)
    cfg = {**v.config(), "plafond": 3}
    t = [datetime(2026, 12, 1, 3, tzinfo=timezone.utc)]
    vus = set()
    passes = math.ceil(len(sites) / cfg["plafond"])
    for i in range(passes):
        client = FauxClient(searx=lambda chemin: reponse_searxng([]))
        r = v.passe(obtenir=client, dormir=lambda s: None, horloge=lambda: t[0], cfg=cfg)
        interroges = {a[2].split("q=site%3A")[1].split("&")[0] for a in client.appels if a[0] == "10.100.0.99"}
        assert len(interroges) == min(3, len(sites) - len(vus)) or i == passes - 1
        assert not (interroges & vus) or len(vus) + len(interroges) > len(sites)
        vus |= interroges
        # Les fichiers (locaux) restent vérifiés pour tous les sites, à chaque passe.
        assert {a[3] for a in client.appels if a[0] == "127.0.0.1"} == set(sites)
        v.enregistrer(r)
        t[0] += timedelta(weeks=1)
    assert vus == set(sites)
    # Passe suivante : les plus anciens repassent ; les autres reprennent leurs valeurs, datées, jamais fraîches.
    r = v.passe(obtenir=FauxClient(searx=lambda chemin: reponse_searxng([])), dormir=lambda s: None,
                horloge=lambda: t[0], cfg=cfg)
    repris = [s for s in r["sites"] if not s["teste"]]
    assert repris and all(s["reprise_du"] and s["reprise_du"] < t[0].isoformat() for s in repris)
    assert all(s["searxng"].startswith("reprise du ") and s["moteurs"]["google"] == 0 for s in repris)
    assert all(s["reprise_du"] is None and s["interroge_le"] == t[0].isoformat() for s in r["sites"] if s["teste"])
    assert any("reprises" in m for m in r["motifs"])


def test_premiere_passe_sans_releve_reste_non_teste(v):  # noqa: F811
    _routes(v, 4)
    r = v.passe(obtenir=FauxClient(searx=lambda chemin: reponse_searxng([])), dormir=lambda s: None,
                cfg={**v.config(), "plafond": 2})
    non = [s for s in r["sites"] if not s["teste"]]
    assert len(non) == 2 and all(s["indexes"] is None and s["reprise_du"] is None for s in non)
    assert r["etat"] == "partielle"


def test_noeud_injoignable_apres_deux_delais(v):  # noqa: F811
    _routes(v, 5, amont=lambda i: ["10.10.0.8", 80] if i < 4 else ["10.100.0.20", 80])

    class Lent(FauxClient):
        def __call__(self, hote, port, chemin, *, host, methode="GET", delai=10.0):
            if hote == "127.0.0.1" and host != "s04.example.org":
                self.appels.append((hote, port, chemin, host, methode))
                raise TimeoutError
            return super().__call__(hote, port, chemin, host=host, methode=methode, delai=delai)

    client = Lent(searx=lambda chemin: reponse_searxng([]))
    r = v.passe(obtenir=client, dormir=lambda s: None, cfg=v.config())
    waf = [a for a in client.appels if a[0] == "127.0.0.1" and a[3] != "s04.example.org"]
    assert [a[3] for a in waf] == ["s00.example.org", "s01.example.org"]   # un délai par site, puis plus rien
    par = {s["site"]: s for s in r["sites"]}
    for h in ("s01.example.org", "s02.example.org", "s03.example.org"):
        assert par[h]["noeud_injoignable"] == "10.10.0.8:80"
        assert par[h]["fichiers"]["robots"]["etat"] is None                 # « — », jamais 0
        if h != "s01.example.org":                                           # sautés : rien de demandé
            assert all(f["etat"] is None for f in par[h]["fichiers"].values())
        assert par[h]["score"] is not None and "Nœud injoignable" in par[h]["recommandations"][0]["texte"]
    assert par["s00.example.org"]["noeud_injoignable"] is None
    assert "délai dépassé" in par["s00.example.org"]["fichiers"]["robots"]["motif"]
    assert par["s04.example.org"]["fichiers"]["robots"]["etat"] == "ok"
    assert any("nœud injoignable (10.10.0.8:80)" in m for m in r["motifs"])


def test_raison_des_moteurs_muets_rendue_telle_quelle(v):  # noqa: F811
    rep = {"results": [], "unresponsive_engines": [["google", "CAPTCHA"], ["qwant", "access denied"], ["brave"]]}
    a = v.analyser(rep, "blog.example.org", ["blog.example.org"], [])
    assert a["raisons_muets"] == {"google": "CAPTCHA", "qwant": "access denied"}   # brave : aucune raison inventée
    site = {"moteurs": a["moteurs"], "fuites": [], "fichiers": {}, "reglage_moteurs": "admettre",
            "raisons_muets": a["raisons_muets"]}
    txt = " ".join(x["texte"] for x in v.recommandations(site, None))
    assert "Google (CAPTCHA)" in txt and "Qwant (access denied)" in txt and "Brave," not in txt.replace("Brave (", "")


def test_repli_html_et_origine_du_tdmrep(v):  # noqa: F811
    def client(hote, port, chemin, **k):
        if chemin in ("/robots.txt", "/.well-known/tdmrep.json"):
            return 200, {"content-type": "text/html"}, b"<!DOCTYPE html><html></html>"
        return 404, {}, b""
    f = v.verifier_fichiers("blog.example.org", "refuser", "admettre", False, client)
    assert "page HTML" in f["robots"]["motif"] and "page HTML" in f["tdmrep"]["motif"]

    def site(hote, port, chemin, **k):
        if chemin == "/.well-known/tdmrep.json":
            return 200, {"content-type": "application/json"}, b'[{"location":"/*","tdm-reservation":0}]'
        return 404, {}, b""
    f = v.verifier_fichiers("blog.example.org", "refuser", "admettre", False, site)
    assert f["tdmrep"]["etat"] == "ecart" and "servi par le site lui-même" in f["tdmrep"]["motif"]
