# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Alertes SMS Free Mobile (#4626) : déclencheurs, seuils, plafonds, secret, codes HTTP, texte sans IP ni clé."""
import io
import json
import os
import sys
import urllib.error
from pathlib import Path

import pytest

RACINE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(RACINE))
import alertes_sms as m  # noqa: E402

CLE = "cleSecreteXYZ123"
SHA = "a" * 64


@pytest.fixture
def env(tmp_path, monkeypatch):
    audit = tmp_path / "audit.log"
    audit.write_text("")
    bans = tmp_path / "bans.jsonl"
    bans.write_text("")
    rapports = tmp_path / "rapports"
    rapports.mkdir()
    etat = tmp_path / "etat"
    etat.mkdir()
    secret = tmp_path / "free-sms.toml"
    secret.write_text(f'utilisateur = "12345678"\ncle = "{CLE}"\n')
    secret.chmod(0o640)
    monkeypatch.setattr(m, "AUDIT", audit)
    monkeypatch.setattr(m, "BANS_WAF", bans)
    monkeypatch.setattr(m, "RAPPORTS_BANC", rapports)
    monkeypatch.setattr(m, "ETAT", etat)
    monkeypatch.setattr(m, "SECRET", secret)
    monkeypatch.setattr(m, "UID_SECRET", os.getuid())
    return tmp_path


def ajouter(p: Path, *lignes):
    with p.open("a") as f:
        for x in lignes:
            f.write(json.dumps(x) + "\n")


def audits(env):
    return [json.loads(x) for x in (env / "audit.log").read_text().splitlines() if '"alertes-sms"' in x]


class Horloge:
    def __init__(self, t=1_800_000_000.0):
        self.t = t

    def __call__(self):
        return self.t


def demon(env, cfg=None, envoyes=None, ok=True):
    envoyes = [] if envoyes is None else envoyes
    cfg = cfg or m.lire_config(env / "absente.toml")
    cfg["nom_box"] = "gk2"
    h = Horloge()
    d = m.Demon(cfg, env / "etat", envoyer=lambda t: (envoyes.append(t), (ok, "envoye" if ok else "trop_de_sms"))[1],
                horloge=h)
    d.delai_panne, d.tourne = 0, (lambda u: False)  # pannes jugées tout de suite ; le délai a ses propres tests
    d.tour()  # premier tour : se place en fin de journaux (rien d'ancien n'est rejoué)
    return d, envoyes, h


# ── déclencheur 1 : banc ─────────────────────────────────────────────────────────────────────────────────────────

def rapport(env, cle, techniques=(), c2=0, appels=0, verdict="Bot Mirai, propagation telnet"):
    (env / "rapports" / f"{cle}.json").write_text(json.dumps(
        {"type": "banc_rapport", "session": "banc-20261209120000-abcdef12", "donnees": {"appels": appels}}))
    (env / "rapports" / f"{cle}.resume.json").write_text(json.dumps(
        {"c2": c2, "analyse_resume": {"verdict": verdict, "score": 80, "techniques": list(techniques)}}))


def ligne_banc(session=None, sha=None):
    # Format réel : packages/secubox-sas-analyse/api/main.py, _auditer("sas_banc_rapport", …)
    x = {"ts": "2026-12-09T12:00:00+00:00", "module": "sas-analyse", "evenement": "sas_banc_rapport",
         "passage": "banc-20261209120000-abcdef12", "empreinte": "f" * 64, "compte": "sas-banc"}
    if session:
        x["session"] = session
    if sha:
        x["sha256"] = sha
    return x


def test_banc_rouge_par_technique(env):
    rapport(env, "s-sess1", techniques=["T1053.003"])
    a = m.alerte_banc(ligne_banc(session="sess1"))
    assert a and a["type"] == "banc_rouge" and "banc-20261209120000-abcdef12" in a["texte"]
    assert "Mirai" in a["texte"]


def test_banc_rouge_par_c2_execute(env):
    rapport(env, SHA, c2=2, appels=40)
    assert m.alerte_banc(ligne_banc(sha=SHA))


def test_banc_c2_sans_execution_pas_rouge(env):
    rapport(env, SHA, c2=2, appels=0)
    assert m.alerte_banc(ligne_banc(sha=SHA)) is None


def test_banc_ambre_ou_absent_ignore(env):
    rapport(env, "s-x", techniques=["T1595"])
    assert m.alerte_banc(ligne_banc(session="x")) is None
    assert m.alerte_banc(ligne_banc(session="absente")) is None
    assert m.alerte_banc({"module": "sas-analyse", "evenement": "sas_banc_rapport_refuse", "session": "x"}) is None
    assert m.alerte_banc(ligne_banc(session="../../etc/passwd")) is None


def test_banc_verdict_sans_ip_ni_empreinte(env):
    rapport(env, "s-v", techniques=["T1036.005"], verdict=f"C2 vers 203.0.113.9 et 2001:db8::1 charge {SHA}")
    a = m.alerte_banc(ligne_banc(session="v"))
    assert m.texte_sur(a["texte"]) and "203.0.113.9" not in a["texte"] and SHA not in a["texte"]


def test_demon_envoie_banc_rouge(env):
    d, envoyes, _ = demon(env)
    rapport(env, "s-r", techniques=["T1037.004"])
    ajouter(env / "audit.log", ligne_banc(session="r"))
    assert d.tour() == ["envoye"]
    assert envoyes[0].startswith("SecuBox gk2 : alerte ROUGE du banc")
    a = audits(env)[-1]
    assert a["evenement"] == "sms_envoye" and a["type"] == "banc_rouge"


# ── déclencheur 2 : bans ─────────────────────────────────────────────────────────────────────────────────────────

def test_ban_audit_sas_telnet():
    # Format réel : packages/secubox-sas-telnet/sbin/sbx-sas-bannir-malware, auditer()
    x = {"ts": "t", "module": "sas-telnet", "action": "ban_malware", "resultat": "applique", "ip": "198.51.100.7",
         "role": "source", "sha256": SHA, "evid": "EVID-1", "raisons": ["yara:x"]}
    assert m.ban_audit(x) == "sas"
    assert m.ban_audit(x | {"resultat": "refuse"}) is None


def test_ban_waf_format_reel():
    # Format réel : packages/secubox-toolbox-ng/cmd/sbxwaf/banstore.go, BanRecord
    assert m.ban_waf({"ip": "198.51.100.7", "cat": "scan", "sev": "high", "at": 1800000000, "exp": 0,
                      "action": "ban"}) == 1800000000.0
    assert m.ban_waf({"ip": "x", "at": 1800000000, "action": "unban"}) is None


def test_seuil_et_fenetre():
    c = m.CompteurBans(seuil=3, fenetre_s=600)
    t = 10_000.0
    assert c.ajouter(t, "waf", t) is None
    assert c.ajouter(t + 700, "waf", t + 700) is None  # le premier est sorti de la fenêtre
    assert c.ajouter(t + 710, "sas", t + 710) is None
    a = c.ajouter(t + 720, "waf", t + 720)
    assert a and a["nombre"] == 3 and "sas 1, waf 2" in a["texte"]
    assert c.ajouter(t + 730, "waf", t + 730) is None  # repart de zéro


def test_ban_ancien_jamais_compte():
    c = m.CompteurBans(seuil=1, fenetre_s=600)
    assert c.ajouter(0.0, "waf", 10_000.0) is None


def test_demon_ban_massif_un_seul_sms_sans_ip(env):
    cfg = m.lire_config(env / "absente.toml")
    cfg["bans"].update(seuil=5, fenetre_minutes=10)
    d, envoyes, h = demon(env, cfg)
    ajouter(env / "bans.jsonl", *[{"ip": f"198.51.100.{i}", "cat": "scan", "sev": "high", "at": int(h.t), "exp": 0,
                                   "action": "ban"} for i in range(12)])
    assert d.tour() == ["envoye", "doublon"]
    assert len(envoyes) == 1 and "ban massif, 5 bans en 10 min (waf 5)" in envoyes[0]
    assert m.texte_sur(envoyes[0])


def test_compactage_waf_ne_rejoue_pas(env):
    cfg = m.lire_config(env / "absente.toml")
    cfg["bans"].update(seuil=3)
    d, envoyes, h = demon(env, cfg)
    ajouter(env / "bans.jsonl", {"ip": "a", "at": int(h.t), "action": "ban"})
    d.tour()
    # compactage : nouveau fichier (inode neuf) qui reprend l'ancien ban
    neuf = env / "bans.neuf"
    ajouter(neuf, {"ip": "a", "at": int(h.t), "action": "ban"}, {"ip": "a", "at": int(h.t), "action": "ban"})
    os.replace(neuf, env / "bans.jsonl")
    d.tour()
    assert len(d.bans.bans) == 1 and envoyes == []


# ── déclencheur 3 : unités ───────────────────────────────────────────────────────────────────────────────────────

def test_panne_file_et_demon(env):
    d, envoyes, _ = demon(env)
    assert m.noter_panne("nginx.service", env / "etat")
    assert not m.noter_panne("../x.service", env / "etat")
    d.delai_panne = m.DELAI_PANNE_S
    assert d.tour() == []                      # délai de grâce : Restart= peut encore relancer l'unité
    d.horloge.t += m.DELAI_PANNE_S
    assert d.tour() == ["envoye"]
    assert "module critique en échec : nginx.service" in envoyes[0]
    assert not list((env / "etat" / "pannes").iterdir())


def test_panne_reprise_seule_sans_sms(env):
    """RuntimeMaxSec= (recyclage prévu de waf-ng) : échec « timeout » puis relance en 5 s → aucun SMS."""
    d, envoyes, _ = demon(env)
    d.delai_panne, d.tourne = m.DELAI_PANNE_S, (lambda u: True)
    assert m.noter_panne("secubox-waf-ng.service", env / "etat")
    assert d.tour() == []
    d.horloge.t += m.DELAI_PANNE_S
    assert d.tour() == ["reprise"] and envoyes == []
    assert not list((env / "etat" / "pannes").iterdir())


def test_unite_tourne(tmp_path):
    (tmp_path / "a.service").mkdir()
    (tmp_path / "a.service" / "cgroup.events").write_text("populated 1\nfrozen 0\n")
    (tmp_path / "b.service").mkdir()
    (tmp_path / "b.service" / "cgroup.events").write_text("populated 0\nfrozen 0\n")
    assert m.unite_tourne("a.service", tmp_path)
    assert not m.unite_tourne("b.service", tmp_path) and not m.unite_tourne("c.service", tmp_path)


def test_appliquer_unites(tmp_path):
    cfg = m.lire_config(tmp_path / "absente.toml")
    vieux = tmp_path / "ancien.service.d"
    vieux.mkdir()
    (vieux / m.DROPIN_NOM).write_text("x")
    poses = m.appliquer_unites(cfg, tmp_path)
    assert "secubox-aggregator.service" in poses and "secubox-waf-ng.service" in poses
    t = (tmp_path / "nginx.service.d" / m.DROPIN_NOM).read_text()
    assert "OnFailure=secubox-alertes-sms-panne@%n.service" in t
    assert not (vieux / m.DROPIN_NOM).exists()


def test_unites_par_defaut_reelles():
    for u in m.DEFAUTS["unites"]["liste"]:
        nom = u.removesuffix(".service")
        if nom.startswith("secubox-"):
            assert list(RACINE.parent.glob(f"*/**/{u}")), u


# ── plafonds et déduplication ────────────────────────────────────────────────────────────────────────────────────

def test_dedup_30_min():
    lim = m.Limiteur(6, 20, 1800)
    assert lim.decider("k", 0) == "envoyer"
    lim.noter_envoi("k", 0)
    assert lim.decider("k", 1799) == "doublon"
    assert lim.decider("k", 1801) == "envoyer"


def test_plafond_heure_et_jour():
    lim = m.Limiteur(2, 3, 1)
    for i, t in enumerate((0, 10)):
        assert lim.decider(f"k{i}", t) == "envoyer"
        lim.noter_envoi(f"k{i}", t)
    assert lim.decider("k2", 20) == "plafond" and lim.retenues == 1
    assert lim.decider("k3", 3700) == "envoyer"
    lim.noter_envoi("k3", 3700)
    assert lim.decider("k4", 7400) == "plafond"  # 3 par jour atteints
    assert lim.retenues == 2


def test_retenues_envoyees_en_un_sms(env):
    cfg = m.lire_config(env / "absente.toml")
    cfg["plafonds"].update(par_heure=1, par_jour=20)
    d, envoyes, h = demon(env, cfg)
    for u in ("nginx.service", "haproxy.service", "unbound.service"):
        m.noter_panne(u, env / "etat")
    assert sorted(d.tour()) == ["envoye", "plafond", "plafond"]
    h.t += 3601
    d.tour()
    assert "2 alertes non envoyées" in envoyes[-1] and d.limiteur.retenues == 0
    ev = [a["evenement"] for a in audits(env)]
    assert ev.count("sms_retenu") == 2


def test_etat_persiste(env):
    d, _, _ = demon(env)
    m.noter_panne("nginx.service", env / "etat")
    d.tour()
    d2 = m.Demon(d.cfg, env / "etat", envoyer=lambda t: (True, "envoye"), horloge=Horloge())
    assert "panne:nginx.service" in d2.limiteur.vus


# ── secret ───────────────────────────────────────────────────────────────────────────────────────────────────────

def test_secret_lu(env):
    assert m.lire_secret() == ("12345678", CLE)


@pytest.mark.parametrize("contenu,motif", [(None, "absent"), ("pas du toml = = =", "mal formé"),
                                           ('utilisateur = "x"\n', "attendues")])
def test_secret_erreurs(env, contenu, motif):
    s = env / "free-sms.toml"
    if contenu is None:
        s.unlink()
    else:
        s.write_text(contenu)
    with pytest.raises(m.ErreurSecret, match=motif):
        m.lire_secret()


def test_secret_ouvert_a_tous_refuse(env):
    (env / "free-sms.toml").chmod(0o644)
    with pytest.raises(m.ErreurSecret, match="au-delà"):
        m.lire_secret()


def test_secret_lien_refuse(env):
    (env / "lien.toml").symlink_to(env / "free-sms.toml")
    with pytest.raises(m.ErreurSecret):
        m.lire_secret(env / "lien.toml")


def test_erreur_secret_auditee_sans_cle(env):
    (env / "free-sms.toml").unlink()
    ok, motif = m.envoyer_sms("SecuBox gk2 : test", ouvrir=lambda *a, **k: pytest.fail("aucun appel réseau"))
    assert not ok and "absent" in motif


# ── HTTP ─────────────────────────────────────────────────────────────────────────────────────────────────────────

class Reponse:
    def __init__(self, status):
        self.status = status

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


@pytest.mark.parametrize("code,ok,motif", [(200, True, "envoye"), (400, False, "parametre_manquant"),
                                           (402, False, "trop_de_sms"), (403, False, "service_inactif_ou_identifiants"),
                                           (500, False, "erreur_serveur"), (418, False, "http_418")])
def test_codes_http(env, code, ok, motif):
    urls = []

    def ouvrir(url, timeout):
        urls.append(url)
        if code == 200:
            return Reponse(200)
        raise urllib.error.HTTPError(url, code, "x", {}, io.BytesIO(b""))

    assert m.envoyer_sms("SecuBox gk2 : essai", ouvrir=ouvrir) == (ok, motif)
    assert urls[0].startswith("https://smsapi.free-mobile.fr/sendmsg?") and f"pass={CLE}" in urls[0]
    assert CLE not in motif


def test_reseau_injoignable(env):
    def ouvrir(url, timeout):
        raise urllib.error.URLError("down")
    assert m.envoyer_sms("SecuBox gk2 : essai", ouvrir=ouvrir) == (False, "reseau (URLError)")


def test_texte_avec_ip_jamais_envoye(env):
    ok, motif = m.envoyer_sms("ban de 198.51.100.7", ouvrir=lambda *a, **k: pytest.fail("appel"))
    assert (ok, motif) == (False, "texte_refuse")


def test_cle_jamais_dans_audit_ni_sortie(env, capsys):
    calls = []

    def ouvrir(url, timeout):
        calls.append(url)
        raise urllib.error.HTTPError(url, 403, "Forbidden", {}, io.BytesIO(b""))
    d = m.Demon(m.lire_config(env / "absente.toml"), env / "etat",
                envoyer=lambda t: m.envoyer_sms(t, ouvrir=ouvrir), horloge=Horloge())
    d.delai_panne, d.tourne = 0, (lambda u: False)
    d.tour()
    m.noter_panne("nginx.service", env / "etat")
    d.tour()
    assert calls
    tout = (env / "audit.log").read_text() + capsys.readouterr().err + (env / "etat" / "etat.json").read_text()
    assert CLE not in tout and "smsapi" not in tout and "12345678" not in tout


@pytest.mark.parametrize("t", ["198.51.100.7", "2001:db8::1", "fe80::1", "2001:0db8:85a3:0000:0000:8a2e:0370:7334",
                               SHA, "d41d8cd98f00b204e9800998ecf8427e"])
def test_assainir_masque(t):
    s = m.assainir(f"x {t} y")
    assert t not in s and m.texte_sur(s)


def test_assainir_garde_unites_et_passages():
    s = m.assainir("passage banc-20261209120000-abcdef12, nginx.service, 12:30:45")
    assert s == "passage banc-20261209120000-abcdef12, nginx.service, 12:30:45"


# ── suivi des journaux ───────────────────────────────────────────────────────────────────────────────────────────

def test_rotation_audit(env):
    d, envoyes, _ = demon(env)
    vieux = env / "audit.log.1"
    os.replace(env / "audit.log", vieux)
    rapport(env, "s-rot", techniques=["T1053.003"])
    ajouter(env / "audit.log", ligne_banc(session="rot"))
    assert d.tour() == ["envoye"]


def test_premier_demarrage_ne_rejoue_pas(env):
    rapport(env, "s-ancien", techniques=["T1053.003"])
    ajouter(env / "audit.log", ligne_banc(session="ancien"))
    _, envoyes, _ = demon(env)
    assert envoyes == []


def test_inactif(env):
    cfg = m.lire_config(env / "absente.toml")
    cfg["actif"] = False
    d, envoyes, _ = demon(env, cfg)
    m.noter_panne("nginx.service", env / "etat")
    assert d.tour() == [] and envoyes == []


def test_config_paquet_sans_secret():
    t = (RACINE / "conf" / "alertes-sms.toml").read_text()
    cfg = m.lire_config(RACINE / "conf" / "alertes-sms.toml")
    assert cfg["bans"]["seuil"] == 50 and cfg["plafonds"]["par_heure"] == 6 and cfg["plafonds"]["par_jour"] == 20
    assert not any(x.split("=")[0].strip() in ("cle", "pass", "utilisateur") for x in t.splitlines())


def test_unites_durcies_et_apparmor():
    for n in ("secubox-alertes-sms.service", "secubox-alertes-sms-panne@.service"):
        u = (RACINE / "systemd" / n).read_text()
        for d in ("User=secubox-alertes-sms", "NoNewPrivileges=yes", "ProtectSystem=strict", "UMask=0027",
                  "AppArmorProfile=secubox-alertes-sms", "StateDirectory=secubox/alertes-sms", "MemoryMax="):
            assert d in u, (n, d)
    p = (RACINE / "apparmor" / "secubox-alertes-sms").read_text()
    assert "/var/log/secubox/audit.log w," in p and "audit.log a" not in p
