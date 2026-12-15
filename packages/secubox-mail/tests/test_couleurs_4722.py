# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4722 lot 1 — couleurs arc-en-ciel en observation : table de décision, seuils, mesure, règle rspamd, API, page."""
import ast
import datetime as dt
import importlib.util
import re
import tomllib
from pathlib import Path

import pytest

PKG = Path(__file__).resolve().parents[1]
LUA = (PKG / "templates" / "rspamd" / "sbx_arc_en_ciel.lua").read_text(encoding="utf-8")
API = (PKG / "api" / "main.py").read_text(encoding="utf-8")
HTML = (PKG / "www" / "mail" / "index.html").read_text(encoding="utf-8")
MAILCTL = (PKG / "sbin" / "mailctl").read_text(encoding="utf-8")

_spec = importlib.util.spec_from_file_location("couleurs", PKG / "lib" / "mail" / "couleurs.py")
C = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(C)
S = C.valider({})


# ── Table de décision (référence unique, miroir de la règle Lua) ─────────────
@pytest.mark.parametrize("entree,attendu", [
    ({"score": 0, "virus": True, "affinite": True, "dmarc": "allow"}, ("violet", "virus")),
    ({"score": 0, "usurpation_locale": True}, ("violet", "usurpation")),
    ({"score": 25}, ("violet", "score")),
    ({"score": 20}, ("violet", "score")),
    ({"score": 12, "affinite": True}, ("rouge", "score")),
    ({"score": 10}, ("rouge", "score")),
    ({"score": 5, "affinite": True, "dmarc": "allow"}, ("orange", "score")),
    ({"score": 4}, ("orange", "score")),
    ({"score": 0, "dmarc": "fail", "affinite": True}, ("orange", "authentification")),
    ({"score": 0, "dkim": "reject"}, ("orange", "authentification")),
    ({"score": 0, "spf": "fail"}, ("orange", "authentification")),
    ({"score": 0, "spf": "fail", "dkim": "allow", "affinite": True, "auth_expediteur": True}, ("vert", "correspondant")),
    ({"score": 3.9, "affinite": True, "auth_expediteur": True}, ("vert", "correspondant")),
    # affinité sur la seule enveloppe, expéditeur non authentifié : jamais vert
    ({"score": 0, "affinite": True}, ("jaune", "inconnu")),
    ({"score": 1, "affinite": True, "dmarc": "allow"}, ("bleu", "dmarc_aligne")),
    ({"score": 1.5, "dmarc": "allow"}, ("bleu", "dmarc_aligne")),
    ({"score": 2.0, "dmarc": "allow"}, ("jaune", "inconnu")),
    ({"score": -1, "spf": "softfail"}, ("jaune", "inconnu")),
    ({"score": 0}, ("jaune", "inconnu")),
])
def test_table_de_decision(entree, attendu):
    assert C.decider(entree, S) == attendu


def test_lua_miroir_de_python():
    """Même ordre de règles, mêmes conditions, mêmes défauts dans la règle Lua."""
    corps = LUA.split("local function decider(e, s)", 1)[1].split("\nend\n", 1)[0]
    retours = re.findall(r"return '(\w+)', '(\w+)'", corps)
    assert retours == [("violet", "virus"), ("violet", "usurpation"), ("violet", "score"), ("rouge", "score"),
                       ("orange", "score"), ("orange", "authentification"), ("vert", "correspondant"),
                       ("bleu", "dmarc_aligne"), ("jaune", "inconnu")]
    assert "e.dmarc == 'fail' or e.dkim == 'reject' or (e.spf == 'fail' and e.dkim ~= 'allow')" in corps
    assert "e.score < s.bleu_score_max" in corps
    assert "if e.affinite and e.auth_expediteur then" in corps
    for k, v in C.DEFAUTS.items():
        lua_v = ("true" if v is True else f"'{v}'" if isinstance(v, str)
                 else (f"{v:.1f}" if isinstance(v, float) else str(v)))
        assert re.search(rf"\b{k} = {re.escape(lua_v)},", LUA), k


def test_toml_par_defaut_egal_aux_defauts():
    with open(PKG / "config" / "mail.toml", "rb") as f:
        assert C.valider(tomllib.load(f)["couleurs"]) == C.DEFAUTS
    assert "'seuil_violet = 20.0'" in (PKG / "lib" / "mail" / "toml.sh").read_text(encoding="utf-8")


@pytest.mark.parametrize("brut", [
    {"seuil_orange": 12.0},                 # orange >= rouge
    {"bleu_score_max": 5.0},                # bleu au-dessus d'orange
    {"seuil_rouge": "10"},                  # chaîne
    {"actif": 1},                           # pas un booléen
    {"affinite_jours": 0},
    {"stats_jours": True},
])
def test_seuils_incoherents_refuses(brut):
    with pytest.raises(ValueError):
        C.valider(brut)


def test_cles_inconnues_ignorees():
    assert C.valider({"inconnue": 3, "seuil_rouge": 12}) == {**C.DEFAUTS, "seuil_rouge": 12.0}


# ── Mesure ───────────────────────────────────────────────────────────────────
def test_analyse_hgetall():
    assert C.analyser_hgetall("vert\n3\njaune\n10\nintrus\n4\n") == \
        {"vert": 3, "bleu": 0, "jaune": 10, "orange": 0, "rouge": 0, "violet": 0}
    assert C.analyser_hgetall("") == dict.fromkeys(C.COULEURS, 0)


def test_stats_par_jour():
    lu = []

    def lecteur(cle):
        lu.append(cle)
        return "rouge\n2\nvert\n1\n"
    r = C.stats(3, "mail", lecteur=lecteur)
    assert len(lu) == 3 and all(k.startswith("sbx:couleurs:") for k in lu)
    assert lu[-1] == "sbx:couleurs:" + dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d")
    assert r["total"]["rouge"] == 6 and r["messages"] == 9 and r["observation"] is True
    assert [j["jour"] for j in r["par_jour"]] == sorted(j["jour"] for j in r["par_jour"])


# ── Règle rspamd : observation seulement ─────────────────────────────────────
def test_regle_ne_change_jamais_l_action():
    code = "\n".join(x for x in LUA.splitlines() if not x.lstrip().startswith("--"))
    assert "force_action" not in code and "set_pre_result" not in code and "set_metric_score" not in code
    poids = re.findall(r"score = ([\d.]+),", LUA)
    assert poids and all(float(p) == 0.0 for p in poids)
    # en-têtes posés, et ceux venus de l'extérieur retirés
    assert "['X-SBX-Couleur'] = 0, ['X-SBX-Score'] = 0" in LUA
    assert "['X-SBX-Couleur'] = { value" in LUA and "['X-SBX-Score'] = { value" in LUA


def test_entetes_exterieurs_retires_avant_tout_retour():
    cb = LUA.split("name = 'SBX_ARC_EN_CIEL'", 1)[1]
    assert cb.index("remove = { ['X-SBX-Couleur'] = 0") < cb.index("if not seuils.actif then return end")


def test_compteur_expire_pose_a_la_creation():
    assert "tonumber(n) == 1" in LUA and LUA.index("'HINCRBY'") > LUA.index("'EXPIRE'")   # EXPIRE dans le rappel


def test_affinites_sans_adresse_en_clair():
    assert "hash.create_specific_keyed(cle_hash, 'blake2'" in LUA and "create_specific(" not in LUA
    assert "not cle_hash" in LUA                                   # sans clé : affinités inactives
    # le journal ne cite que la couleur et la raison
    for args in re.findall(r"rspamd_logger\.\w+\(task, '[^']*', ([^)]*)\)", LUA):
        assert {x.strip() for x in args.split(",")} <= {"N", "err", "couleur", "raison"}, args


def test_deploy_configtest_retour_arriere_et_reload():
    bloc = MAILCTL.split("cmd_couleurs() {", 1)[1].split("\n}\n", 1)[0]
    i_test, i_reload = bloc.index("rspamadm configtest"), bloc.index("systemctl reload rspamd")
    assert i_test < i_reload
    ra = MAILCTL.split("_couleurs_retour_arriere() {", 1)[1].split("\n}\n", 1)[0]
    assert 'mv -f "$f.avant-couleurs" "$f"' in ra and "systemctl reload rspamd" in ra and "postfix reload" in ra
    assert "_couleurs_nettoyer" in ra and "_couleurs_nettoyer" in bloc
    # chaque étape qui écrit ou contrôle déclenche le retour arrière
    for motif in ("ecriture", "dofile", "postconf", "postfix_check", "configtest", "reload_rspamd", "reload_postfix"):
        assert f'_couleurs_retour_arriere "$ct" {motif}' in bloc, motif
    assert "restart" not in bloc and "restart" not in ra
    # retrait Postfix indépendant de rspamd, sans écraser un header_checks étranger
    assert "/^X-SBX-/ IGNORE" in bloc and "header_checks=regexp:/etc/postfix/sbx_header_checks" in bloc
    assert "postfix check" in bloc
    # clé d'empreinte : secret hors dépôt, root seul dans le conteneur
    assert 'COULEURS_CLE="/etc/secubox/secrets/mail-couleurs.key"' in MAILCTL
    assert "chmod 0640 \"$COULEURS_CLE\"" in bloc and "chmod 0600 /etc/rspamd/sbx_arc_en_ciel.key.new" in bloc
    assert "_antispam_audit" in bloc
    assert "couleurs)    shift; cmd_couleurs" in MAILCTL


# ── API ──────────────────────────────────────────────────────────────────────
def test_routes_gardees():
    assert '@app.get("/couleurs/stats", dependencies=[Depends(require_lecture)])' in API
    assert '@app.get("/couleurs/derniers", dependencies=[Depends(require_jwt)])' in API


def _fn(nom):
    arbre = ast.parse(API)
    fn = next(n for n in arbre.body if isinstance(n, ast.FunctionDef) and n.name == nom)
    ns = {"_COULEURS": C.COULEURS}
    exec(compile(ast.Module(body=[fn], type_ignores=[]), "main.py", "exec"), ns)
    return ns[nom]


def test_derniers_depuis_l_historique():
    h = {"rows": [
        {"unix_time": 2, "score": 1.0, "sender_smtp": "a@x.fr", "rcpt_smtp": ["b@y.fr"],
         "symbols": {"SBX_COULEUR_BLEU": {"score": 0, "options": ["dmarc_aligne"]}, "R_DKIM_ALLOW": {}}},
        {"unix_time": 1, "symbols": {"R_SPF_ALLOW": {}}},          # pas de couleur : ignoré
    ]}
    assert _fn("_couleurs_derniers")(h) == [{"ts": 2, "couleur": "bleu", "raison": "dmarc_aligne",
                                             "expediteur": "a@x.fr", "destinataire": "b@y.fr", "score": 1.0}]
    assert _fn("_couleurs_derniers")({}) == []


# ── Page ─────────────────────────────────────────────────────────────────────
def test_page_onglet_couleurs():
    assert 'id="t-couleurs"' in HTML and "'couleurs'" in HTML.split("const ONGLETS", 1)[1].split(";", 1)[0]
    assert "lire('/couleurs/stats?jours=7')" in HTML and "lire('/couleurs/derniers')" in HTML
    corps = HTML.split("function rendreCouleurs", 1)[1].split("// -----", 1)[0]
    assert "innerHTML" not in corps                     # adresses venues du courrier : jamais en HTML
    for c, v in {"vert": "#2ecc71", "bleu": "#3b82f6", "jaune": "#ffd23f", "orange": "#ff9f1c",
                 "rouge": "#ff4d5e", "violet": "#a78bfa"}.items():
        assert f"--c-{c}:{v}" in HTML


def test_conteneur_sans_nom_refuse(capsys):
    assert C.main(["stats", "--conteneur"]) == 2
    assert C.main(["stats", "--conteneur", "--json"]) == 2


def test_postinst_journalise():
    pi = (PKG / "debian" / "postinst").read_text(encoding="utf-8")
    assert "mailctl couleurs deploy 2>&1)" in pi and "logger -t secubox-mail" in pi


def test_entetes_spdx():
    for p in (PKG / "templates" / "rspamd" / "sbx_arc_en_ciel.lua", PKG / "lib" / "mail" / "couleurs.py"):
        assert "SPDX-License-Identifier: LicenseRef-CMSD-1.0" in p.read_text(encoding="utf-8")[:300]
