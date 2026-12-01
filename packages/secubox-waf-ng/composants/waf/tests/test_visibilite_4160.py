# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4160 — Visibilité des sites publics : sites publics, analyse SearXNG (moteurs muets = None), fuites, score,
cadence et plafond (faux client, aucun réseau), double tampon et passe dégradée, historique borné, routes et gardes."""
import json
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from .test_modes_3741 import c  # noqa: F401 — fixture de l'API (faux ctl)

ICI = Path(__file__).resolve().parents[1]
PAQUET = ICI.parents[1]

PUBLICS = ["blog.example.org", "hall.box.example.org"]
PRIVES = ["admin.box.example.org"]


@pytest.fixture
def v(tmp_path, monkeypatch):
    from api import visibilite as m
    for nom, val in (("DOSSIER", tmp_path), ("RELEVE", tmp_path / "visibilite.json"),
                     ("HISTORIQUE", tmp_path / "visibilite-historique.json"), ("VERROU", tmp_path / ".verrou"),
                     ("ROUTES", tmp_path / "routes.json"), ("HAPROXY_TOML", tmp_path / "haproxy.toml"),
                     ("PUBLICS_TOML", tmp_path / "publics.toml"), ("SEARXNG_TOML", tmp_path / "searxng.toml"),
                     ("CONFIG", tmp_path / "visibilite.toml"), ("STATS7J", tmp_path / "stats7j.json")):
        monkeypatch.setattr(m, nom, val)
    (tmp_path / "routes.json").write_text(json.dumps({
        "blog.example.org": ["10.100.0.10", 80], "hall.box.example.org": ["127.0.0.1", 8080],
        "admin.box.example.org": ["127.0.0.1", 9000], "contourne.example.org": ["10.100.0.11", 80],
        "lan.local": ["10.100.0.12", 80]}))
    (tmp_path / "haproxy.toml").write_text('[vhosts.contourne]\ndomain = "contourne.example.org"\nwaf_bypass = true\n')
    (tmp_path / "searxng.toml").write_text('[lxc]\nip = "10.100.0.99"\n[searxng]\nport = 8888\n')
    return m


def reponse_searxng(resultats, muets=()):
    return {"results": resultats, "unresponsive_engines": [[e, "timeout"] for e in muets]}


class FauxClient:
    """Fichiers servis conformes (IA refusées, moteurs admis) ; SearXNG répond `searx` (ou lève)."""

    def __init__(self, searx=None, waf_ok=True):
        self.appels, self.searx, self.waf_ok = [], searx, waf_ok

    def __call__(self, hote, port, chemin, *, host, methode="GET", delai=10.0):
        self.appels.append((hote, port, chemin, host, methode))
        if hote == "127.0.0.1" and port == 8085:
            if not self.waf_ok:
                raise ConnectionRefusedError
            if chemin == "/robots.txt":
                return 200, {}, (b"User-agent: *\nContent-Signal: search=yes, ai-input=no, ai-train=no\n"
                                 b"Disallow: /api/\nSitemap: https://x/sitemap.xml\n")
            if chemin == "/.well-known/tdmrep.json":
                return 200, {}, b'[{"location":"/*","tdm-reservation":1}]'
            if chemin == "/":
                return 200, {"content-type": "text/html", "tdm-reservation": "1"}, b""
            return 404, {}, b""
        if isinstance(self.searx, Exception):
            raise self.searx
        corps = self.searx(chemin) if callable(self.searx) else self.searx
        return 200, {}, json.dumps(corps).encode()


# ── sites publics, analyse, fuites ───────────────────────────────────────

def test_sites_publics_sans_bypass_ni_admin(v):
    pub, priv = v.sites_publics(json.loads(v.ROUTES.read_text()), v._toml(v.HAPROXY_TOML))
    assert pub == PUBLICS
    assert set(priv) == {"admin.box.example.org", "contourne.example.org", "lan.local"}


def test_url_searxng_vient_de_la_config(v):
    assert v.url_searxng() == "http://10.100.0.99:8888"
    v.SEARXNG_TOML.unlink()
    assert v.url_searxng() == ""                                  # rien de codé en dur
    assert v.url_searxng("http://10.100.0.85:8888/") == "http://10.100.0.85:8888"
    assert v.url_searxng("file:///etc/passwd") == ""


def test_analyse_moteur_muet_none_jamais_zero(v):
    r = v.analyser(reponse_searxng([
        {"url": "https://blog.example.org/a", "title": "A", "content": "x", "engines": ["google", "bing"]},
        {"url": "https://blog.example.org/b", "title": "B", "content": "y", "engine": "qwant"},
        {"url": "https://ailleurs.test/z", "title": "Z", "engines": ["google"]}], muets=("brave",)),
        "blog.example.org", PUBLICS, PRIVES)
    assert r["moteurs"] == {"google": 1, "bing": 1, "duckduckgo": 0, "qwant": 1, "brave": None}
    assert r["pages"] == 2 and r["fuites"] == [] and len(r["resultats"]) == 2      # hors domaine : ignoré
    absent = v.analyser(None, "blog.example.org", PUBLICS, PRIVES)
    assert set(absent["moteurs"].values()) == {None} and absent["pages"] is None and absent["fuites"] is None


def test_fuites_hote_non_public_et_chemins_prives(v):
    r = v.analyser(reponse_searxng([
        {"url": "https://admin.box.example.org/", "engines": ["bing"]},
        {"url": "https://hall.box.example.org/api/v1/x", "engines": ["google"]},
        {"url": "https://hall.box.example.org/login.html", "engines": ["google"]},
        {"url": "https://interne.hall.box.example.org/", "engines": ["google"]},
        {"url": "https://hall.box.example.org/", "engines": ["google"]}]),
        "hall.box.example.org", PUBLICS, PRIVES)
    assert [f["motif"] for f in r["fuites"]] == ["hôte non public", "chemin privé (/api/)",
                                                 "chemin privé (/login)", "hôte non public"]
    assert r["pages"] == 1


# ── score et recommandations ─────────────────────────────────────────────

def _site(moteurs, fuites=(), fichiers=None, reglage="admettre"):
    f = fichiers or {k: {"etat": "ok", "motif": ""} for k in ("robots", "tdmrep", "security", "entete_tdm", "plan")}
    return {"moteurs": moteurs, "fuites": list(fuites), "fichiers": f, "reglage_moteurs": reglage, "reglage_ia": "refuser"}


def test_score_formule():
    from api import visibilite as m
    tous = {e: 3 for e in m.MOTEURS}
    assert m.score(_site(tous)) == {"score": 100, "partiel": False, "non_mesure": []}
    s = m.score(_site({**tous, "bing": 0, "qwant": 0}, fuites=[{"url": "u", "motif": "m"}]))
    assert s["score"] == round(40 * 3 / 5 + 30 + 10 + 10)                       # 24 + 30 + 10 + 10 = 74
    refuse = m.score(_site({e: 0 for e in m.MOTEURS}, reglage="refuser"))
    assert refuse["score"] == 100                                               # intention respectée


def test_score_partiel_sans_mesure_jamais_zero():
    from api import visibilite as m
    s = _site({e: None for e in m.MOTEURS})
    s["fuites"] = None
    r = m.score(s)
    assert r["partiel"] and set(r["non_mesure"]) == {"indexation", "fuites"} and r["score"] == 100
    s["fichiers"] = {k: {"etat": None} for k in s["fichiers"]}
    assert m.score(s)["score"] is None


def test_recommandations_claires():
    from api import visibilite as m
    s = _site({"google": 2, "bing": 0, "duckduckgo": None, "qwant": 0, "brave": 1},
              fuites=[{"url": "https://admin.x/", "motif": "hôte non public"}])
    s["fichiers"]["plan"] = {"etat": "ecart", "motif": "aucun plan"}
    textes = [r["texte"] for r in m.recommandations(s, 4)]
    assert textes[0].startswith("Fuite : https://admin.x/")
    assert any("Plan du site absent" in t for t in textes)
    assert any("ignorent le site : Bing, Qwant" in t for t in textes)
    assert any("Sans réponse cette semaine : DuckDuckGo" in t and "pas un zéro" in t for t in textes)
    assert any("4 passage(s) de robots qui contournent" in t for t in textes)


def test_fichier_non_conforme_content_signal(v):
    def client(hote, port, chemin, **k):
        if chemin == "/robots.txt":
            return 200, {}, b"User-agent: *\nContent-Signal: search=yes, ai-input=yes, ai-train=yes\n"
        return 404, {}, b""
    f = v.verifier_fichiers("blog.example.org", "refuser", "admettre", False, client)
    assert f["robots"]["etat"] == "ecart" and "ai-train=yes (attendu no)" in f["robots"]["motif"]
    assert f["tdmrep"]["etat"] == "ecart" and f["security"]["etat"] == "sans_objet"
    assert f["entete_tdm"]["etat"] is None                          # page non HTML : non vérifiable, pas un écart
    assert f["plan"]["etat"] == "ecart"


# ── passe : requêtes, cadence, plafond, aucune donnée privée ─────────────

def test_passe_cadence_plafond_et_requetes_publiques_seulement(v):
    v.CONFIG.write_text("pause_s = 0.5\nplafond = 1\n")               # pause bornée à 3 s au moins
    cfg = v.config()
    assert cfg["pause_s"] == 3.0 and cfg["plafond"] == 1
    attentes = []
    client = FauxClient(searx=lambda chemin: reponse_searxng([]))
    r = v.passe(obtenir=client, dormir=attentes.append, cfg={**cfg, "plafond": 2})
    searx = [a for a in client.appels if a[0] == "10.100.0.99"]
    assert len(searx) == 2 and attentes == [3.0]                     # une pause entre deux requêtes, pas avant
    for a in searx:
        q = a[2]
        assert q.startswith("/search?") and "format=json" in q and "engines=google%2Cbing%2Cduckduckgo%2Cqwant%2Cbrave" in q
        assert "admin" not in q and "contourne" not in q and "lan.local" not in q
    assert {a[2].split("q=site%3A")[1].split("&")[0] for a in searx} == set(PUBLICS)
    waf = [a for a in client.appels if a[0] == "127.0.0.1"]
    assert all(a[1] == 8085 and a[3] in PUBLICS for a in waf)        # Host: d'un site public, jamais d'XFF
    assert r["etat"] == "complete" and r["requetes_searxng"] == 2

    attentes.clear()
    r = v.passe(obtenir=FauxClient(searx=lambda chemin: reponse_searxng([])), dormir=attentes.append, cfg=cfg)
    assert r["requetes_searxng"] == 1 and r["etat"] == "partielle" and attentes == []
    non = [s for s in r["sites"] if not s["teste"]]
    assert len(non) == 1 and non[0]["searxng"] == "non testé (plafond)" and non[0]["indexes"] is None
    assert "plafond" in " ".join(r["motifs"])


def test_passe_searxng_injoignable_degradee(v):
    r = v.passe(obtenir=FauxClient(searx=ConnectionRefusedError()), dormir=lambda s: None, cfg=v.config())
    assert r["etat"] == "degradee"
    assert all(set(s["moteurs"].values()) == {None} and s["score"] is not None and s["partiel"] for s in r["sites"])


# ── écriture : double tampon, passe dégradée, historique ─────────────────

def _releve(etat, quand, score=80):
    return {"etat": etat, "genere_le": quand, "motifs": [], "ia": {"ia_vues_7j": 3, "contournements_7j": 0},
            "sites": [{"site": "blog.example.org", "score": score, "indexes": 4, "pages": 9, "fuites": []}]}


def test_passe_degradee_n_ecrase_pas_le_complet(v):
    assert v.enregistrer(_releve("complete", "2026-11-30T03:00:00+00:00")) == "ecrit"
    assert v.enregistrer(_releve("degradee", "2026-12-01T03:00:00+00:00", score=10)) == "garde"
    d = json.loads(v.RELEVE.read_text())
    assert d["etat"] == "complete" and d["sites"][0]["score"] == 80
    assert d["tentative"]["etat"] == "degradee"
    assert not list(v.DOSSIER.glob(".*.tmp"))                       # aucun reste de fichier temporaire
    hist = json.loads(v.HISTORIQUE.read_text())
    assert [h["sites"]["blog.example.org"]["score"] for h in hist] == [80]
    assert v.enregistrer(_releve("complete", "2026-12-01T04:00:00+00:00", score=90)) == "ecrit"
    assert json.loads(v.RELEVE.read_text())["sites"][0]["score"] == 90


def test_historique_hebdomadaire_borne(v):
    t0 = datetime(2024, 1, 1, 3, tzinfo=timezone.utc)
    for i in range(30):
        v.enregistrer(_releve("complete", (t0 + timedelta(weeks=i)).isoformat()), semaines=12)
    hist = json.loads(v.HISTORIQUE.read_text())
    assert len(hist) == 12 and hist[-1]["semaine"] == v.semaine((t0 + timedelta(weeks=29)).isoformat())
    v.enregistrer(_releve("complete", (t0 + timedelta(weeks=29, hours=1)).isoformat(), score=55), semaines=12)
    hist = json.loads(v.HISTORIQUE.read_text())
    assert len(hist) == 12 and hist[-1]["sites"]["blog.example.org"]["score"] == 55   # même semaine : remplacée
    assert v.enregistrer(_releve("complete", "2026-01-01T00:00:00+00:00"), semaines=500) == "ecrit"
    assert len(json.loads(v.HISTORIQUE.read_text())) <= 104


def test_verrou_un_seul_exemplaire(v):
    assert v.en_cours() is False
    with v.verrou():
        assert v.en_cours() is True
        with pytest.raises(BlockingIOError):
            with v.verrou():
                pass
    assert v.en_cours() is False


# ── API ──────────────────────────────────────────────────────────────────

def test_routes_gardes(c):  # noqa: F811
    from api import publics as p
    from secubox_core.auth import require_jwt, require_lecture
    gardes = {(r.path, m): {d.call for d in r.dependant.dependencies} for r in p.router.routes for m in r.methods}
    assert require_lecture in gardes[("/visibilite", "GET")]
    assert require_jwt in gardes[("/visibilite/relancer", "POST")]
    c.waf.app.dependency_overrides.clear()
    assert c.post("/visibilite/relancer").status_code in (401, 403)


def test_lecture_du_cache_sans_recherche(c, v, monkeypatch):  # noqa: F811
    from api import publics as p
    monkeypatch.setattr(p, "_visibilite", v)
    vide = c.get("/visibilite").json()
    assert vide["releve"] is None and vide["historique"] == [] and vide["en_cours"] is False
    v.enregistrer(_releve("complete", "2026-11-30T03:00:00+00:00"))
    d = c.get("/visibilite").json()
    assert d["releve"]["sites"][0]["site"] == "blog.example.org" and len(d["historique"]) == 1
    assert d["ia"]["ia_vues_7j"] is None                               # relevé 7 j absent : « — », pas 0
    assert c.ctl.appels == []                                          # aucune commande, aucune recherche


def test_relancer_argv_exact_et_audit(c):  # noqa: F811
    r = c.post("/visibilite/relancer")
    assert r.status_code == 200 and r.json()["ok"] is True
    assert c.ctl.appels == [(["sudo", "-n", "/usr/bin/systemctl", "start", "--no-block",
                              "secubox-waf-visibilite.service"], None)]
    lignes = c.audit.read_text()
    assert "waf-visibilite" in lignes and "relance demandée" in lignes and "ok relance" in lignes


def test_relancer_echec_503_audite(c, monkeypatch):  # noqa: F811
    monkeypatch.setattr(c.m, "_executer", lambda argv, e: subprocess.CompletedProcess(argv, 1, b"", b""))
    assert c.post("/visibilite/relancer").status_code == 503
    assert "refus rc=1" in c.audit.read_text()


# ── paquet ───────────────────────────────────────────────────────────────

def test_sudoers_unite_et_postinst():
    sudoers = (ICI / "sudoers" / "secubox-waf").read_text()
    assert "Cmnd_Alias SBX_WAF_VISIBILITE = /usr/bin/systemctl start --no-block secubox-waf-visibilite.service\n" in sudoers
    assert "secubox ALL=(root) NOPASSWD: SBX_WAF_VISIBILITE" in sudoers
    unite = (PAQUET / "systemd" / "secubox-waf-visibilite.service").read_text()
    for ligne in ("User=secubox", "SupplementaryGroups=secubox-waf", "NoNewPrivileges=yes", "ProtectSystem=strict",
              "ReadWritePaths=/var/lib/secubox/waf", "ProtectHome=yes", "PrivateTmp=yes", "ProtectKernelTunables=yes",
              "ProtectControlGroups=yes", "RestrictSUIDSGID=yes", "LockPersonality=yes", "UMask=0027",
              "CapabilityBoundingSet=\n", "AppArmorProfile=secubox-waf-visibilite", "Type=oneshot"):
        assert ligne in unite, ligne
    assert "OnCalendar=weekly" in (PAQUET / "systemd" / "secubox-waf-visibilite.timer").read_text()
    postinst = (PAQUET / "debian" / "postinst").read_text()
    assert "systemctl enable --now secubox-waf-visibilite.timer" in postinst
    assert "secubox-waf-visibilite.service" not in postinst                # jamais la passe à l'installation
    rules = (PAQUET / "debian" / "rules").read_text()
    assert "sbin/secubox-waf-visibilite" in rules and "apparmor/secubox-waf-visibilite" in rules
    profil = (PAQUET / "apparmor" / "secubox-waf-visibilite").read_text()
    assert "/var/lib/secubox/waf/visibilite.json rw," in profil and "audit.log" not in profil


def test_verrou_en_lecture_seule_suffit_4165(v):
    """#4165 : un verrou laissé en lecture seule par un autre compte (0640) ne doit pas empêcher la passe."""
    import os
    v.VERROU.write_text("")
    os.chmod(v.VERROU, 0o440)
    with v.verrou():
        assert v.en_cours()
