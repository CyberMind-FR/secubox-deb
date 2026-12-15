# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4722 lot 3c — liens publicitaires et traqueurs : export des cartes, pose atomique, raison « publicitaire »,
règle « Promotions », page et API. Tout en observation."""
import datetime as dt
import importlib.util
import json
import re
import subprocess
import tomllib
from pathlib import Path

import pytest

PKG = Path(__file__).resolve().parents[1]


def _charger(nom):
    spec = importlib.util.spec_from_file_location(nom, PKG / "lib" / "mail" / f"{nom}.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


P = _charger("pub")
C = _charger("couleurs")
A = _charger("arc")
LUA_PUB = (PKG / "templates" / "rspamd" / "sbx_url_pub.lua").read_text(encoding="utf-8")
LUA_ARC = (PKG / "templates" / "rspamd" / "sbx_arc_en_ciel.lua").read_text(encoding="utf-8")
MAILCTL = (PKG / "sbin" / "mailctl").read_text(encoding="utf-8")
S = C.valider({})


# ── Analyse des listes ───────────────────────────────────────────────────────
def test_analyser_easylist_ne_garde_que_les_domaines_entiers():
    texte = "\n".join([
        "! commentaire", "[Adblock Plus 2.0]", "||regie.example^", "||Traq.Example^$third-party",
        "||chemin.example/pub.js", "||opt.example^$script", "##.banniere", "/ads/*", "@@||exempt.example^",
        "||x^", "||bad_domain.example^",
    ])
    b, e = P.analyser(texte, "easylist")
    assert b == {"regie.example", "traq.example"}
    assert e == {"exempt.example"}


def test_analyser_domaines_et_hosts():
    b, _ = P.analyser("# c\nregie.example\n0.0.0.0 hote.example\n*.joker.example\nnon valide\n", "domains")
    assert b == {"regie.example", "hote.example", "joker.example"}


def test_compacter_retire_sous_domaines_et_exceptions():
    d = {"regie.example", "a.regie.example", "b.c.regie.example", "autre.example", "x.exempt.example", "exempt.example"}
    assert P.compacter(d, {"exempt.example"}) == ["autre.example", "regie.example"]


def test_plafonner_garde_les_plus_courts():
    d = ["a.b.c.example", "court.example", "x.example"]
    garde, coupes = P.plafonner(d, len("x.example\ncourt.example\n"))
    assert garde == ["court.example", "x.example"] and coupes == 1


def _cache(tmp_path):
    c = tmp_path / "cache"
    c.mkdir()
    (c / "easylist.txt").write_text("||regie.example^\n||double.example^\n@@||sauve.example^\n")
    (c / "oisd-small.txt").write_text("autre-regie.example\nsous.regie.example\nsauve.example\n")
    (c / "easyprivacy.txt").write_text("||traqueur.example^\n||double.example^\n")
    return c


def test_exporter_categories_et_etat(tmp_path, monkeypatch):
    monkeypatch.setattr(P, "LISTE_BLANCHE", str(tmp_path / "absent"))
    sortie = tmp_path / "out"
    etat = P.exporter(str(_cache(tmp_path)), str(sortie))
    assert (sortie / "sbx_pub.map").read_text() == "autre-regie.example\nregie.example\n"
    # un domaine des deux catégories reste traqueur
    assert (sortie / "sbx_traqueurs.map").read_text() == "double.example\ntraqueur.example\n"
    assert etat["cartes"]["pub"]["domaines"] == 2 and etat["cartes"]["traqueur"]["domaines"] == 2
    assert set(etat["sources"]) == {"easylist", "oisd-small", "easyprivacy"}
    assert json.loads((sortie / "etat.json").read_text())["cartes"]["pub"]["sha256"]


def test_exporter_sans_cache_refuse(tmp_path):
    with pytest.raises(RuntimeError):
        P.exporter(str(tmp_path / "vide"), str(tmp_path / "out"))


def test_exporter_plafond(tmp_path, monkeypatch):
    monkeypatch.setattr(P, "LISTE_BLANCHE", str(tmp_path / "absent"))
    etat = P.exporter(str(_cache(tmp_path)), str(tmp_path / "out"), plafond=len("regie.example\n"))
    assert etat["cartes"]["pub"]["domaines"] == 1 and etat["cartes"]["pub"]["coupes"] == 1


# ── Pose dans le conteneur ───────────────────────────────────────────────────
class Faux:
    """Faux lxc-attach : journal des appels ; `wc` renvoie le nombre de lignes reçues (ou `faux_wc`)."""
    def __init__(self, faux_wc=None, echec_bascule=False):
        self.appels, self.faux_wc, self.echec_bascule = [], faux_wc, echec_bascule

    def __call__(self, ct, *cmd, entree=None, timeout=60):
        script = cmd[-1]
        self.appels.append(script)
        rc, out = 0, ""
        if "wc -l" in script:
            out = str(self.faux_wc if self.faux_wc is not None else (entree or "").count("\n")) + "\n"
        if script.startswith("mv -f") and self.echec_bascule:
            rc = 1
        return subprocess.CompletedProcess(cmd, rc, out, "")


@pytest.fixture
def exporte(tmp_path, monkeypatch):
    monkeypatch.setattr(P, "LISTE_BLANCHE", str(tmp_path / "absent"))
    monkeypatch.setattr(P, "AUDIT", str(tmp_path / "audit.log"))
    sortie = tmp_path / "out"
    P.exporter(str(_cache(tmp_path)), str(sortie))
    return sortie


def test_pousser_pose_puis_ne_repousse_pas_l_identique(exporte, tmp_path):
    f = Faux()
    r = P.pousser("mail", str(exporte), executer=f)
    assert r["pousse"] is True
    assert any(s.startswith('mv -f "/etc/rspamd/sbx_pub.map.new"') for s in f.appels)
    assert "mail_pub_cartes_posees" in (tmp_path / "audit.log").read_text()
    f2 = Faux()
    assert P.pousser("mail", str(exporte), executer=f2) == {"pousse": False, "raison": "inchangé"}
    assert f2.appels == []
    assert P.pousser("mail", str(exporte), executer=Faux(), force=True)["pousse"] is True


def test_pousser_carte_tronquee_retour_arriere(exporte, tmp_path):
    f = Faux(faux_wc=1)
    with pytest.raises(RuntimeError):
        P.pousser("mail", str(exporte), executer=f)
    assert any("avant-pub" in s and "mv -f" in s for s in f.appels[-1:])
    assert not any(s.startswith("mv -f") for s in f.appels)
    assert "mail_pub_retour_arriere" in (tmp_path / "audit.log").read_text()
    assert "pousse" not in P.lire_etat(str(exporte))


def test_pousser_bascule_echouee_retour_arriere(exporte):
    f = Faux(echec_bascule=True)
    with pytest.raises(RuntimeError):
        P.pousser("mail", str(exporte), executer=f)
    assert "avant-pub" in f.appels[-1]


def test_pousser_sans_export(tmp_path):
    with pytest.raises(RuntimeError):
        P.pousser("mail", str(tmp_path), executer=Faux())


def test_stats_part(tmp_path):
    donnees = {"sbx:pub:20261215": "messages\n10\navec_pub\n4\npixel\n2\ninconnu\n9\n",
               "sbx:pub:20261214": "messages\n10\navec_pub\n1\n"}
    r = P.stats(2, "mail", lecteur=lambda c: donnees.get(c, ""), sortie=str(tmp_path),
                aujourd_hui=dt.date(2026, 12, 15))
    assert r["total"]["messages"] == 20 and r["total"]["avec_pub"] == 5 and r["part_pub"] == 0.25
    assert [j["jour"] for j in r["par_jour"]] == ["2026-12-14", "2026-12-15"]
    assert r["observation"] is True


# ── Raison « publicitaire » ──────────────────────────────────────────────────
@pytest.mark.parametrize("entree,attendu", [
    ({"score": 1, "pub_part": 0.5, "pub_liens": 3}, ("orange", "publicitaire")),
    ({"score": 1, "dmarc": "allow", "pub_part": 0.3, "pub_liens": 2}, ("orange", "publicitaire")),
    ({"score": 1, "dmarc": "allow", "pub_part": 0.29, "pub_liens": 5}, ("bleu", "dmarc_aligne")),
    ({"score": 1, "pub_part": 0.9, "pub_liens": 1}, ("jaune", "inconnu")),
    ({"score": 0, "affinite": True, "auth_expediteur": True, "pub_part": 1, "pub_liens": 9}, ("vert", "correspondant")),
    ({"score": 12, "pub_part": 1, "pub_liens": 9}, ("rouge", "score")),
    ({"score": 0, "dmarc": "fail", "pub_part": 1, "pub_liens": 9}, ("orange", "authentification")),
])
def test_decider_publicitaire(entree, attendu):
    assert C.decider(entree, S) == attendu


def test_decider_publicitaire_reglable():
    s = C.valider({"pub_couleur": "jaune"})
    assert C.decider({"score": 0, "pub_part": 1, "pub_liens": 3}, s) == ("jaune", "publicitaire")
    s = C.valider({"pub_actif": False})
    assert C.decider({"score": 0, "pub_part": 1, "pub_liens": 3}, s) == ("jaune", "inconnu")


@pytest.mark.parametrize("brut", [{"pub_couleur": "violet"}, {"pub_couleur": "vert"}, {"pub_part_min": 0},
                                  {"pub_part_min": 1.5}, {"pub_part_min": True}, {"pub_liens_min": 0}])
def test_valider_pub_refuse(brut):
    with pytest.raises(ValueError):
        C.valider(brut)


def test_lua_miroir_publicitaire():
    corps = LUA_ARC.split("local function decider(e, s)", 1)[1].split("\nend\n", 1)[0]
    i_vert, i_pub, i_bleu = corps.index("'correspondant'"), corps.index("'publicitaire'"), corps.index("'dmarc_aligne'")
    assert i_vert < i_pub < i_bleu
    assert "s.pub_actif and e.pub_liens >= s.pub_liens_min and e.pub_part >= s.pub_part_min" in corps
    assert "get_symbol('SBX_URL_PUB')" in LUA_ARC


def test_toml_defauts_pub():
    with open(PKG / "config" / "mail.toml", "rb") as f:
        c = tomllib.load(f)["couleurs"]
    assert {k: c[k] for k in ("pub_actif", "pub_part_min", "pub_liens_min", "pub_couleur")} == \
        {"pub_actif": True, "pub_part_min": 0.3, "pub_liens_min": 2, "pub_couleur": "orange"}


# ── Règle rspamd : observation ──────────────────────────────────────────────
def test_lua_pub_poids_nuls_et_aucune_action():
    assert re.findall(r"score = ([\d.]+)", LUA_PUB) == ["0.0", "0.0"]
    assert "force_action" not in LUA_PUB and "set_pre_result" not in LUA_PUB
    for sym in ("SBX_URL_PUB", "SBX_URL_TRAQUEUR", "SBX_PIXEL_SUIVI", "SBX_DESABONNEMENT"):
        assert f"'{sym}'" in LUA_PUB
    assert "/etc/rspamd/sbx_pub.map" in LUA_PUB and "/etc/rspamd/sbx_traqueurs.map" in LUA_PUB


def test_mailctl_pose_la_regle_avec_retour_arriere():
    assert "/etc/rspamd/sbx_url_pub.lua /etc/rspamd/sbx_pub.map /etc/rspamd/sbx_traqueurs.map" in MAILCTL
    assert "dofile('/etc/rspamd/sbx_url_pub.lua')" in MAILCTL
    assert "pub)         shift; cmd_pub" in MAILCTL


def test_minuterie_installee():
    rules = (PKG / "debian" / "rules").read_text()
    assert "secubox-mail-pub.timer" in rules and "secubox-mail-pub.service" in rules
    assert "secubox-mail-pub.timer" in (PKG / "debian" / "postinst").read_text()
    assert "secubox-mail-pub.timer" in (PKG / "debian" / "prerm").read_text()
    assert "ExecStart=/usr/sbin/mailctl pub rafraichir" in (PKG / "debian" / "secubox-mail-pub.service").read_text()


# ── Règle « Promotions » ─────────────────────────────────────────────────────
B = "alice@exemple.fr"


def test_promotions_decochee_par_defaut():
    assert A.REGLES_DEFAUT["promotions"] is False
    assert A.generer_boite({}, B) is None


def test_promotions_sieve():
    code = A.generer_boite({"promotions": True}, B)
    assert 'if header :contains "X-SBX-Couleur" "raison=publicitaire" {\n    fileinto :create "Promotions";' in code
    assert "À vérifier" not in code


def test_promotions_et_a_verifier_sans_double():
    code = A.generer_boite({"promotions": True, "a_verifier": True}, B)
    assert 'allof(header :matches "X-SBX-Couleur" ["orange*"], not header :contains "X-SBX-Couleur" ' \
           '"raison=publicitaire")' in code
    seul = A.generer_boite({"a_verifier": True}, B)
    assert "publicitaire" not in seul


def test_page_et_api():
    mc = (PKG / "www" / "mail" / "mon-courrier.html").read_text()
    assert 'name="promotions"' in mc and "promotions: f.promotions.checked" in mc
    assert "promotions: bool = False" in (PKG / "api" / "routers" / "arc.py").read_text()
    api = (PKG / "api" / "main.py").read_text()
    assert '@app.get("/couleurs/pub", dependencies=[Depends(require_lecture)])' in api
    html = (PKG / "www" / "mail" / "index.html").read_text()
    assert "id=\"pubSpark\"" in html and "/couleurs/pub?jours=7" in html


@pytest.mark.parametrize("langue", ["en-US", "en-GB", "de-DE", "es-ES", "it-IT"])
def test_i18n_complet(langue):
    d = json.loads((PKG / "www" / "mail" / "i18n" / f"{langue}.json").read_text())
    for k in ("mc.promo", "mc.promo.s", "rb.promo", "r.pub", "pub.titre", "pub.carte", "pub.part", "pub.obs",
              "pub.aucune"):
        assert d.get(k), k


# ── Revue de sécurité de la PR #4730 ─────────────────────────────────────────
def test_lire_sur_refuse_lien_et_trop_gros(tmp_path):
    vrai = tmp_path / "vrai.txt"
    vrai.write_text("||regie.example^\n")
    lien = tmp_path / "lien.txt"
    lien.symlink_to(vrai)
    with pytest.raises(OSError):
        P.lire_sur(str(lien))
    with pytest.raises(OSError):
        P.lire_sur(str(vrai), maxi=3)
    assert P.lire_sur(str(vrai)) == "||regie.example^\n"


def test_exporter_ignore_source_liee(tmp_path, monkeypatch):
    monkeypatch.setattr(P, "LISTE_BLANCHE", str(tmp_path / "absent"))
    c = _cache(tmp_path)
    (c / "easyprivacy.txt").unlink()
    (c / "easyprivacy.txt").symlink_to(c / "easylist.txt")
    etat = P.exporter(str(c), str(tmp_path / "out"))
    assert "easyprivacy" not in etat["sources"]


def test_dossier_sortie_refuse_inscriptible_et_lien(tmp_path):
    d = tmp_path / "ouvert"
    d.mkdir()
    d.chmod(0o777)
    with pytest.raises(RuntimeError):
        P.dossier_sur(str(d))
    lien = tmp_path / "lien"
    lien.symlink_to(tmp_path)
    with pytest.raises(RuntimeError):
        P.dossier_sur(str(lien))


def test_ecriture_sans_nom_previsible(exporte):
    assert not list(exporte.glob("*.new")) and not list(exporte.glob(".*"))
    assert "mkstemp" in (PKG / "lib" / "mail" / "pub.py").read_text()


def test_retour_arriere_echoue_audite(exporte, tmp_path):
    class Pire(Faux):
        def __call__(self, ct, *cmd, entree=None, timeout=60):
            r = super().__call__(ct, *cmd, entree=entree, timeout=timeout)
            if "avant-pub\" \"$f\"" in cmd[-1]:
                r.returncode = 1
            return r
    with pytest.raises(RuntimeError, match="ÉCHOUÉ"):
        P.pousser("mail", str(exporte), executer=Pire(faux_wc=0))
    assert "mail_pub_retour_arriere_echec" in (tmp_path / "audit.log").read_text()


def test_idn_accepte():
    assert P.domaine_valide("regie.xn--p1ai") and P.domaine_valide("xn--80ak6aa92e.com")
    assert not P.domaine_valide("regie.xn--")


def test_lua_pub_couleur_bornee_et_expire():
    assert "seuils.pub_couleur = 'orange'" in LUA_ARC
    assert "stats_jours * 86400" in LUA_PUB and "'3456000'" not in LUA_PUB


def test_unite_durcie():
    u = (PKG / "debian" / "secubox-mail-pub.service").read_text()
    for opt in ("UMask=0027", "ProtectSystem=full", "ReadWritePaths=-/var/lib/secubox/mail/pub -/var/log/secubox",
                "ProtectKernelTunables=true", "ProtectControlGroups=true", "RestrictSUIDSGID=true",
                "LockPersonality=true", "NoNewPrivileges=true"):
        assert opt in u, opt
    assert "lxc-attach" in u        # pourquoi root


def _resolveur(tmp_path, contenu, lien=False):
    corps = MAILCTL.split("_resolveur_box() {", 1)[1].split("\n}\n", 1)[0]
    script = corps.split("sh -c '", 1)[1].split("' sh \"$LXC_GATEWAY\"", 1)[0]
    f = tmp_path / "resolv.conf"
    if lien:
        f.symlink_to(tmp_path / "absent")
    elif contenu is not None:
        f.write_text(contenu)
    subprocess.run(["sh", "-c", script.replace("f=/etc/resolv.conf", f"f={f}"), "sh", "10.100.0.1"], check=True)
    return f.read_text() if f.exists() else None


@pytest.mark.parametrize("avant,apres", [
    ("nameserver 10.100.0.1\nnameserver 9.9.9.9\n", "nameserver 10.100.0.1\n"),
    ("nameserver 8.8.8.8\nnameserver 1.1.1.1\n", "nameserver 10.100.0.1\n"),
    (None, "nameserver 10.100.0.1\n"),
    ("nameserver 192.0.2.53\nnameserver 9.9.9.9\n", "nameserver 192.0.2.53\nnameserver 9.9.9.9\n"),
    ("search lan\nnameserver 9.9.9.9\n", "search lan\nnameserver 9.9.9.9\n"),
])
def test_resolveur_box(tmp_path, avant, apres):
    assert _resolveur(tmp_path, avant) == apres


def test_resolveur_lien_pendant_remplace(tmp_path):
    assert _resolveur(tmp_path, None, lien=True) == "nameserver 10.100.0.1\n"
    assert "9.9.9.9\\n\" > /etc/resolv.conf" not in MAILCTL
