# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4722 lot 2 — Sieve à deux niveaux, apprentissage par le geste, calibrage automatique, API « Mon courrier ».

Aucun conteneur : lxc-attach / redis / mailctl sont remplacés. `sievec` n'est utilisé que s'il est présent sur le poste
(sinon la compilation réelle se fait sur gk2 au déploiement : `mailctl arc deploy`).
"""
import email.utils
import hashlib
import importlib.machinery
import importlib.util
import itertools
import json
import re
import shutil
import subprocess
import types
from pathlib import Path

import pytest

PKG = Path(__file__).resolve().parents[1]


def _charger(nom, chemin):
    loader = importlib.machinery.SourceFileLoader(nom, str(chemin))
    spec = importlib.util.spec_from_loader(nom, loader)
    m = importlib.util.module_from_spec(spec)
    loader.exec_module(m)
    return m


A = _charger("arc", PKG / "lib" / "mail" / "arc.py")
K = _charger("calibrage", PKG / "lib" / "mail" / "calibrage.py")
P = _charger("sbx_apprendre", PKG / "templates" / "dovecot" / "sbx-apprendre")
BOITE = "alice@exemple.fr"
INTERDITS = re.compile(r"\b(discard|reject|ereject|vacation)\b")


def _code(sieve: str) -> str:
    return "\n".join(x for x in sieve.splitlines() if not x.lstrip().startswith("#"))


# ─── Script global ────────────────────────────────────────────────────────────
@pytest.mark.parametrize("rouge,orange", list(itertools.product(A.ACTIONS["rouge"], A.ACTIONS["orange"])))
def test_global_violet_toujours_quarantaine_puis_stop(rouge, orange):
    s = A.generer_global({"violet": "quarantaine", "rouge": rouge, "orange": orange})
    code = _code(s)
    assert not INTERDITS.search(code)
    # violet = premier test, fileinto Quarantaine immédiatement suivi de stop
    premier = code.split("if ", 1)[1]
    assert premier.startswith('header :matches "X-SBX-Couleur" ["violet*"]')
    bloc = premier.split("}", 1)[0]
    assert 'fileinto :create "Quarantaine";' in bloc and bloc.strip().endswith("stop;")
    assert bloc.index("fileinto") < bloc.index("stop")
    assert ("rouge*" in code) == (rouge != "aucun") and ("orange*" in code) == (orange != "aucun")
    assert 'header :matches "X-Spam-Status" "Yes*"' in code      # règle #1181 conservée
    assert "INBOX" not in code


@pytest.mark.parametrize("brut", [{"violet": "indesirables"}, {"violet": "aucun"}, {"jaune": "aucun"},
                                  {"rouge": "supprimer"}, {"orange": "discard"}, "x"])
def test_politique_refusee(brut):
    with pytest.raises(ValueError):
        A.valider_politique(brut)


def test_politique_par_defaut():
    assert A.valider_politique(None) == {"violet": "quarantaine", "rouge": "indesirables", "orange": "aucun"}


# ─── Script de la boîte ───────────────────────────────────────────────────────
@pytest.mark.parametrize("combo", list(itertools.product([False, True], repeat=4)))
def test_boite_chaque_combinaison(combo):
    r = dict(zip(A.REGLES, combo))
    r["renvoi_adresse"] = "bob@ailleurs.org" if r["renvoi_vert"] else ""
    s = A.generer_boite(r, BOITE)
    if not any(combo):
        assert s is None
        return
    code = _code(s)
    assert not INTERDITS.search(code)
    assert "violet" not in code and "stop" not in code           # jamais toucher au violet, jamais couper le script perso
    req = json.loads(re.search(r"^require (\[.*\]);$", code, re.M).group(1))
    assert {"fileinto", "mailbox", "variables"} <= set(req)
    assert ("copy" in req) == r["renvoi_vert"] and ("imap4flags" in req) == r["alerte_paiement"]
    assert ("body" in req) == r["alerte_paiement"]
    assert ('fileinto :create "À vérifier"' in code) == r["a_verifier"]
    assert ('fileinto :create "Factures"' in code) == r["factures"]
    assert ("addflag \"$SbxPaiement\"" in code) == r["alerte_paiement"]
    redirects = re.findall(r"redirect (.*);", code)
    assert redirects == ([':copy "bob@ailleurs.org"'] if r["renvoi_vert"] else [])
    if r["renvoi_vert"]:
        assert 'if header :matches "X-SBX-Couleur" ["vert*"] {\n    redirect :copy' in code
    assert code.count("{") == code.count("}")


@pytest.mark.parametrize("adr", ["", "pas-une-adresse", "a@b", 'x"@y.fr', "a@b.fr\nredirect", "a b@c.fr", "a@b.fr,c@d.fr",
                                 "a@b..fr", BOITE, "ALICE@exemple.fr", ["a@b.fr"], 3])
def test_adresse_renvoi_refusee(adr):
    with pytest.raises(ValueError):
        A.valider_regles({"renvoi_vert": True, "renvoi_adresse": adr}, BOITE)


def test_adresse_renvoi_minuscules_et_une_seule():
    assert A.valider_regles({"renvoi_vert": True, "renvoi_adresse": " Bob@Ailleurs.ORG "}, BOITE)["renvoi_adresse"] == "bob@ailleurs.org"
    with pytest.raises(ValueError):
        A.valider_regles({"inconnue": True}, BOITE)
    with pytest.raises(ValueError):
        A.valider_regles({"factures": "oui"}, BOITE)


@pytest.mark.parametrize("b", ["../x@y.fr", "a/b@c.fr", "a@../../etc", ".a@b.fr", "a@b", "", "a@b.fr/..", None])
def test_boite_traversee_refusee(b):
    with pytest.raises(ValueError):
        A.chemin_boite(b)


def test_chemin_boite():
    assert A.chemin_boite("Alice@Exemple.fr") == "/var/vmail/exemple.fr/alice"


@pytest.mark.skipif(not shutil.which("sievec"), reason="sievec absent du poste : compilé sur gk2 par mailctl arc deploy")
def test_sievec_compile_tout(tmp_path):  # pragma: no cover - dépend du poste
    textes = [A.generer_global(dict(zip(("violet", "rouge", "orange"), ("quarantaine", r, o))))
              for r, o in itertools.product(A.ACTIONS["rouge"], A.ACTIONS["orange"])]
    for combo in itertools.product([False, True], repeat=4):
        r = dict(zip(A.REGLES, combo), renvoi_adresse="bob@ailleurs.org" if combo[3] else "")
        if any(combo):
            textes.append(A.generer_boite(r, BOITE))
    for i, t in enumerate(textes):
        f = tmp_path / f"s{i}.sieve"
        f.write_text(t, encoding="utf-8")
        assert subprocess.run(["sievec", str(f), str(tmp_path / f"s{i}.svbin")]).returncode == 0, t


# ─── mail.toml [couleurs.politique] (double tampon) ───────────────────────────
def test_remplacer_table_garde_le_reste():
    t = '[a]\nx = 1\n\n[couleurs.politique]\nrouge = "aucun"\n# commentaire\n\n[b]\ny = 2\n'
    n = A.remplacer_table(t, "couleurs.politique", {"violet": "quarantaine", "rouge": "quarantaine", "orange": "aucun"})
    assert '[a]\nx = 1\n' in n and '[b]\ny = 2\n' in n and "# commentaire" in n
    assert n.count("[couleurs.politique]") == 1 and 'rouge = "quarantaine"' in n
    n2 = A.remplacer_table("[a]\nx = 1", "couleurs.politique", {"violet": "quarantaine"})
    assert n2.endswith('[couleurs.politique]\nviolet = "quarantaine"\n')


def test_ecrire_politique(tmp_path):
    f = tmp_path / "mail.toml"
    f.write_text('[couleurs]\nseuil_orange = 4.0\n', encoding="utf-8")
    A.ecrire_politique({"violet": "quarantaine", "rouge": "aucun", "orange": "a_verifier"}, str(f))
    assert A.lire_politique(str(f)) == {"violet": "quarantaine", "rouge": "aucun", "orange": "a_verifier"}
    assert (tmp_path / "mail.toml.avant-politique").read_text() == '[couleurs]\nseuil_orange = 4.0\n'
    with pytest.raises(ValueError):
        A.ecrire_politique({"violet": "aucun"}, str(f))
    assert A.lire_politique(str(f))["orange"] == "a_verifier"       # refus : rien n'a changé


# ─── Écriture dans le conteneur (faux lxc-attach) ─────────────────────────────
class Faux:
    def __init__(self, codes=None):
        self.appels, self.codes = [], codes or {}

    def __call__(self, ct, *cmd, entree=None, timeout=60):
        self.appels.append((cmd, entree))
        rc = 0
        for motif, code in self.codes.items():
            if motif in " ".join(cmd):
                rc = code
        sortie = "malice@exemple.fr\nalice@exemple.fr\n" if cmd[:1] == ("cut",) else ""
        return types.SimpleNamespace(returncode=rc, stdout=sortie, stderr="")


def test_script_boite_valeurs_en_parametres_et_sievec_avant_bascule():
    s = A.SCRIPT_BOITE
    assert s.index('sievec "$f.new"') < s.index('mv -f "$f.new" "$f"')
    assert "chown 5000:5000" in s and ".dovecot.sieve" not in s and "/sieve/" not in s   # jamais le script perso
    f = Faux()
    A.appliquer_boite("mail", BOITE, "require [];", f)
    cmd, entree = f.appels[0]
    assert cmd[:3] == ("sh", "-c", A.SCRIPT_BOITE) and cmd[3:] == ("sbx", "/var/vmail/exemple.fr/alice")
    assert entree == "require [];"


@pytest.mark.parametrize("code,motif", [(3, "sievec refuse"), (4, "boîte inconnue"), (5, "compilation finale")])
def test_appliquer_boite_echec(code, motif):
    with pytest.raises(RuntimeError, match=motif):
        A.appliquer_boite("mail", BOITE, "x", lambda *a, **k: types.SimpleNamespace(returncode=code))


def test_ecrire_regles_base_et_audit(tmp_path, monkeypatch):
    monkeypatch.setattr(A, "AUDIT_LOG", str(tmp_path / "audit.log"))
    db = A.base(str(tmp_path / "arc.db"))
    f = Faux()
    r = A.ecrire_regles("mail", BOITE, {"factures": True, "renvoi_vert": True, "renvoi_adresse": "bob@ailleurs.org"}, db, f)
    assert r["factures"] and A.lire_regles(db, BOITE) == r
    journal = (tmp_path / "audit.log").read_text()
    assert "bob@ailleurs.org" not in journal and BOITE not in journal and "arc_regles_boite" in journal
    # tout décoché : le fichier de la boîte est retiré
    A.ecrire_regles("mail", BOITE, {}, db, f)
    assert f.appels[-1][0][2] == A.SCRIPT_RETIRER


def test_ecrire_regles_boite_inconnue(tmp_path):
    db = A.base(str(tmp_path / "arc.db"))
    with pytest.raises(ValueError, match="inconnue"):
        A.ecrire_regles("mail", "lice@exemple.fr", {"factures": True}, db, Faux())


def _gabarits(tmp_path, monkeypatch):
    monkeypatch.setattr(A, "TEMPLATES", str(PKG / "templates"))
    monkeypatch.setattr(A, "AUDIT_LOG", str(tmp_path / "audit.log"))
    monkeypatch.setattr(A, "CONFIG", str(tmp_path / "absent.toml"))
    monkeypatch.setattr(A.lire_politique, "__defaults__", (str(tmp_path / "absent.toml"),))


def test_deployer_ordre(tmp_path, monkeypatch):
    _gabarits(tmp_path, monkeypatch)
    f = Faux()
    A.deployer("mail", f, cle_hote=str(tmp_path / "pas-de-cle"))
    cmds = [" ".join(c) for c, _ in f.appels]
    i_essai = next(i for i, c in enumerate(cmds) if "sbx-global.sieve" in c)
    i_sauve = next(i for i, c in enumerate(cmds) if A.SCRIPT_SAUVER in c)
    i_conf = next(i for i, c in enumerate(cmds) if c == "doveconf -n")
    i_reload = next(i for i, c in enumerate(cmds) if c == "doveadm reload")
    assert i_essai < i_sauve < i_conf < i_reload
    assert not any(A.SCRIPT_RESTAURER in c for c in cmds)
    global_ecrit = next(e for c, e in f.appels if "/var/vmail/sieve/default.sieve" in c and e)
    assert 'fileinto :create "Quarantaine";\n    stop;' in global_ecrit
    assert "arc_politique_posee" in (tmp_path / "audit.log").read_text()


@pytest.mark.parametrize("panne", ["doveconf", "doveadm reload", "sievec \"$1\""])
def test_deployer_retour_arriere(tmp_path, monkeypatch, panne):
    _gabarits(tmp_path, monkeypatch)
    f = Faux({panne: 1})
    with pytest.raises(RuntimeError, match="précédente remise"):
        A.deployer("mail", f, cle_hote=str(tmp_path / "pas-de-cle"))
    assert any(A.SCRIPT_RESTAURER in " ".join(c) for c, _ in f.appels)
    assert "arc_retour_arriere" in (tmp_path / "audit.log").read_text()


def test_deployer_global_qui_ne_compile_pas_ne_touche_a_rien(tmp_path, monkeypatch):
    _gabarits(tmp_path, monkeypatch)
    f = Faux({"sbx-global.sieve": 1})
    with pytest.raises(RuntimeError, match="rien n'a changé"):
        A.deployer("mail", f)
    assert len(f.appels) == 1


def test_gabarits_dovecot():
    conf = (PKG / "templates" / "dovecot" / "sbx-arc.conf").read_text()
    assert "sieve_before2 = file:%h/sbx-regles.sieve" in conf and "imapsieve_mailbox1_name = Junk" in conf
    assert "imapsieve_mailbox2_from = Junk" in conf and "sieve_before =" not in conf.replace("sieve_before2", "")
    for s in ("spam", "ham"):
        t = (PKG / "templates" / "dovecot" / f"sbx-apprendre-{s}.sieve").read_text()
        assert f'pipe :copy "sbx-apprendre" ["{s}", "${{u}}"];' in t and not INTERDITS.search(_code(t))
    install = (PKG / "lib" / "mail" / "install.sh").read_text()
    assert "!include_try /etc/dovecot/sbx-arc.conf" in install


# ─── Alertes « paiement » ─────────────────────────────────────────────────────
def test_noter_alertes_plafond(tmp_path):
    db = A.base(str(tmp_path / "arc.db"))
    b = A.noter_alertes(db, {BOITE: 5, "bob@x.fr": 1}, 3, jour="2026-12-15")
    assert b == {"notees": 4, "plafonnees": 2}
    b = A.noter_alertes(db, {BOITE: 1}, 3, jour="2026-12-15")
    assert b == {"notees": 0, "plafonnees": 1}
    assert A.noter_alertes(db, {BOITE: 1}, 3, jour="2026-12-16") == {"notees": 1, "plafonnees": 0}


def test_plafond_borne():
    assert A.plafond_jour({"couleurs": {"alertes": {"max_par_jour": 50}}}) == 3
    assert A.plafond_jour({"couleurs": {"alertes": {"max_par_jour": 5}}}) == 5


def test_relever_alertes(tmp_path, monkeypatch):
    monkeypatch.setattr(A, "AUDIT_LOG", str(tmp_path / "audit.log"))
    monkeypatch.setattr(A, "lire_toml", lambda *a: {})
    db = A.base(str(tmp_path / "arc.db"))
    with db:
        db.execute("INSERT INTO regles VALUES (?, ?, ?)", (BOITE, json.dumps({"alerte_paiement": True}), "t"))
    sortie = "user\tmailbox\tuid\nalice@exemple.fr\tINBOX\t12\nalice@exemple.fr\tÀ vérifier\t3\nbob@x.fr\tINBOX\t1\n"
    appels = []

    def faux(ct, *cmd, entree=None, timeout=60):
        appels.append(cmd)
        return types.SimpleNamespace(returncode=0, stdout=sortie if cmd[:2] == ("doveadm", "-f") else "")
    assert A.relever_alertes("mail", db, faux) == {"notees": 2, "plafonnees": 0}
    flags = [c for c in appels if c[:2] == ("doveadm", "flags")]
    assert len(flags) == 6 and all(c[2] in ("add", "remove") for c in flags)      # jamais « replace » (garde \Seen)
    assert BOITE not in (tmp_path / "audit.log").read_text()


# ─── Programme d'apprentissage (imapsieve) ────────────────────────────────────
def _message(couleur="orange", score="6.20", de="Bob <Bob@Ailleurs.org>"):
    return (f"From: {de}\r\nTo: {BOITE}\r\nSubject: x\r\nX-SBX-Couleur: {couleur}; raison=score\r\n"
            f"X-SBX-Score: {score}\r\n\r\ncorps\r\n").encode()


@pytest.mark.parametrize("sens", ["ham", "spam"])
def test_apprendre(monkeypatch, tmp_path, sens):
    cle = "ab" * 32
    appels = []
    monkeypatch.setattr(P.subprocess, "run", lambda cmd, **k: appels.append(cmd) or types.SimpleNamespace(returncode=0))
    vrai_open = open

    def faux_open(chemin, *a, **k):
        if chemin == "/etc/dovecot/sbx_arc_en_ciel.key":
            return types.SimpleNamespace(read=lambda: cle + "\n")
        if chemin == "/etc/rspamd/sbx_arc_en_ciel.json":
            return _Json({"affinite_jours": 30})
        return vrai_open(chemin, *a, **k)
    monkeypatch.setattr("builtins.open", faux_open)
    monkeypatch.setattr(P.sys, "stdin", types.SimpleNamespace(buffer=types.SimpleNamespace(read=lambda n: _message())))
    assert P.main([sens, BOITE]) == 0
    assert appels[0] == ["rspamc", "-h", "127.0.0.1:11334", "learn_" + sens]
    redis = [c[2:] for c in appels if c[:2] == ["redis-cli", "--raw"]]
    attendu = "sbx:aff:" + hashlib.blake2b(f"{BOITE}|bob@ailleurs.org".encode(), key=cle.encode()).hexdigest()[:32]
    assert ["HINCRBY", redis[0][1], f"{sens}:6", "1"] == redis[0] and redis[0][1].startswith("sbx:reclass:")
    assert ["HINCRBY", redis[1][1], f"{sens}_c:orange", "1"] == redis[1]
    if sens == "ham":
        assert redis[-1] == ["SETEX", attendu, str(30 * 86400), "1"]
    else:
        assert redis[-1] == ["DEL", attendu]
    assert not any("ailleurs" in " ".join(c) for c in redis)      # aucune adresse en clair


class _Json:
    def __init__(self, d):
        self.d = d

    def read(self, *a):
        return json.dumps(self.d)

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def test_apprendre_refuse_arguments(monkeypatch):
    monkeypatch.setattr(P.subprocess, "run", lambda *a, **k: pytest.fail("aucun appel attendu"))
    assert P.main(["autre", BOITE]) == 0 and P.main(["ham", "../x"]) == 0 and P.main([]) == 0


def test_empreinte_identique_a_la_regle_lua():
    lua = (PKG / "templates" / "rspamd" / "sbx_arc_en_ciel.lua").read_text()
    assert "create_specific_keyed(cle_hash, 'blake2', locale .. '|' .. externe):hex():sub(1, 32)" in lua
    assert "empreinte(rc, exp)" in lua                    # arrivée : (boîte, expéditeur), comme sbx-apprendre
    assert "'sbx:scores:'" in lua and "math.floor(score)" in lua
    assert email.utils.parseaddr("Bob <Bob@Ailleurs.org>")[1].lower() == "bob@ailleurs.org"


# ─── Calibrage automatique ────────────────────────────────────────────────────
S0 = {"actif": True, "seuil_orange": 4.0, "seuil_rouge": 10.0, "seuil_violet": 20.0, "bleu_score_max": 2.0,
      "affinite_jours": 180, "stats_jours": 40}
AUTO = K.valider_auto({})
HIST = {b: 20 for b in range(-2, 25)}            # 540 messages


def test_echantillon_minimal():
    n, motif = K.proposer({0: 199}, {}, {3: 50}, S0, AUTO)
    assert n == S0 and "insuffisant" in motif


def test_trop_peu_de_reclassements():
    n, motif = K.proposer(HIST, {12: 2}, {3: 2}, S0, AUTO)
    assert n == S0 and "reclassements" in motif


def test_pas_maximal_par_jour():
    # beaucoup d'indésirables à 2-3 : orange voudrait descendre à 3 (borne) ; rouge voudrait descendre loin
    n, motif = K.proposer(HIST, {}, {2: 40, 3: 40, 8: 30}, S0, AUTO)
    assert motif == "ajusté"
    assert n["seuil_orange"] == 3.0 and n["seuil_rouge"] == 9.0                  # -1 au plus
    assert n["seuil_violet"] >= 19.0 and n["seuil_violet"] <= 20.0


def test_bornes_dures():
    a = K.valider_auto({"pas_max": 5.0, "orange_min": 3.5, "rouge_max": 11.0})
    n, _ = K.proposer(HIST, {7: 10, 8: 10, 9: 10, 10: 10, 11: 50, 12: 50}, {1: 30}, S0, a)
    assert n["seuil_orange"] >= 3.5 and n["seuil_rouge"] <= 11.0


def test_violet_ne_monte_jamais():
    # des légitimes sortis de Junk à 21-24 pousseraient violet vers le haut : refusé
    n, _ = K.proposer(HIST, {21: 50, 22: 50, 23: 50}, {5: 1}, S0, K.valider_auto({"pas_max": 5.0}))
    assert n["seuil_violet"] <= 20.0
    s = dict(S0, seuil_violet=16.0)
    for _ in range(10):
        n, _ = K.proposer(HIST, {17: 80}, {1: 1}, s, AUTO)
        assert n["seuil_violet"] <= s["seuil_violet"]
        s = n


def test_ordre_tenu_sinon_rien():
    a = K.valider_auto({"orange_min": 9.0, "orange_max": 12.0, "rouge_min": 7.0, "rouge_max": 9.0, "pas_max": 5.0})
    n, motif = K.proposer(HIST, {}, {10: 50, 11: 50}, S0, a)
    if motif == "ajusté":
        assert n["bleu_score_max"] <= n["seuil_orange"] < n["seuil_rouge"] < n["seuil_violet"]
    else:
        assert n == S0


@pytest.mark.parametrize("brut", [{"jours": 0}, {"pas_max": 9}, {"orange_min": 9, "orange_max": 3}, {"actif": "oui"},
                                  {"min_echantillon": -1}])
def test_auto_refuse(brut):
    with pytest.raises(ValueError):
        K.valider_auto(brut)


def _etat(tmp_path, monkeypatch, toml=""):
    monkeypatch.setattr(K, "ETAT_DIR", str(tmp_path))
    monkeypatch.setattr(K, "AUDIT_LOG", str(tmp_path / "audit.log"))
    (tmp_path / "mail.toml").write_text(toml)
    monkeypatch.setattr(K.couleurs, "CONFIG", str(tmp_path / "mail.toml"))
    monkeypatch.setattr(K.couleurs, "SEUILS_AUTO", str(tmp_path / "seuils-auto.json"))
    for f in (K.couleurs.lire_toml_brut, K.couleurs.lire_config):
        monkeypatch.setattr(f, "__defaults__", (str(tmp_path / "mail.toml"),))


def _lecteur(cle):
    if cle.startswith("sbx:scores:"):
        return "\n".join(f"{b}\n2" for b in range(-2, 25))       # 54 / jour, 14 jours = 756
    if cle.endswith(K.couleurs._jours(1)[0]):
        return "spam:2\n40\nspam:3\n40\nham:12\n1\n"
    return ""


def test_calibrer_applique_audite_historise(tmp_path, monkeypatch):
    _etat(tmp_path, monkeypatch)
    deploye = []
    r = K.calibrer("mail", _lecteur, lambda: deploye.append(1))
    assert r["change"] and deploye == [1]
    assert r["apres"]["seuil_orange"] == 3.0 and r["avant"]["seuil_orange"] == 4.0
    assert K.couleurs.lire_config()["seuil_orange"] == 3.0                   # fusion des seuils auto
    assert K.lire_json("calibrage-historique.json", [])[0]["apres"] == r["apres"]
    assert "couleurs_calibrage_auto" in (tmp_path / "audit.log").read_text()


def test_calibrer_retour_arriere(tmp_path, monkeypatch):
    _etat(tmp_path, monkeypatch)

    def panne():
        raise RuntimeError("configtest")
    r = K.calibrer("mail", _lecteur, panne)
    assert not r["change"] and not (tmp_path / "seuils-auto.json").exists()
    assert K.couleurs.lire_config()["seuil_orange"] == 4.0
    assert "couleurs_calibrage_retour_arriere" in (tmp_path / "audit.log").read_text()


def test_calibrer_gel_et_inactif(tmp_path, monkeypatch):
    _etat(tmp_path, monkeypatch)
    K.geler(True)
    assert K.calibrer("mail", _lecteur, lambda: pytest.fail("gelé"))["motif"].startswith("gelé")
    K.geler(False)
    _etat(tmp_path, monkeypatch, "[couleurs.auto]\nactif = false\n")
    assert not K.calibrer("mail", _lecteur, lambda: pytest.fail("inactif"))["change"]


def test_seuils_auto_hors_bornes_ignores(tmp_path, monkeypatch):
    _etat(tmp_path, monkeypatch, "[couleurs.auto]\norange_min = 3.0\norange_max = 8.0\n")
    (tmp_path / "seuils-auto.json").write_text(json.dumps({"seuils": {"seuil_orange": 1.0, "seuil_rouge": 9.0,
                                                                       "seuil_violet": 20.0}}))
    assert K.couleurs.lire_config()["seuil_orange"] == 4.0
    (tmp_path / "seuils-auto.json").write_text(json.dumps({"seuils": {"seuil_orange": 5.0, "seuil_rouge": 9.0,
                                                                       "seuil_violet": 20.0}}))
    assert K.couleurs.lire_config()["seuil_orange"] == 5.0


# ─── Paquet ───────────────────────────────────────────────────────────────────
def test_paquet():
    rules = (PKG / "debian" / "rules").read_text()
    for u in ("arc-alertes.service", "arc-alertes.timer", "calibrage.service", "calibrage.timer"):
        assert f"debian/secubox-mail-{u}" in rules
    assert "templates/dovecot" in rules
    assert "mailctl arc deploy" in (PKG / "debian" / "postinst").read_text()
    mailctl = (PKG / "sbin" / "mailctl").read_text()
    assert "arc)         shift; cmd_arc" in mailctl and "calibrage.py" in mailctl
    assert "2.20.0-1~trixie1" in (PKG / "debian" / "changelog").read_text().splitlines()[0]
