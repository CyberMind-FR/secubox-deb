# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Alertes SMS Free Mobile (#4626, #4696) : collecte dans le journal, résumé quotidien, plafond d'un SMS par jour,
secret, codes HTTP, texte sans IP ni clé."""
import io
import json
import os
import sys
import urllib.error
from datetime import datetime, timezone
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


JOUR = datetime(2026, 12, 13, 20, 0, tzinfo=timezone.utc)


def collecteur(env, cfg=None):
    cfg = cfg or m.lire_config(env / "absente.toml")
    cfg["nom_box"] = "gk2"
    h = Horloge()
    c = m.Collecteur(cfg, env / "etat", horloge=h, tourne=lambda u: False)
    c.delai_panne = 0  # pannes jugées tout de suite ; le délai a ses propres tests
    c.tour()  # premier tour : se place en fin de journaux (rien d'ancien n'est rejoué)
    return c, h


def jdj(env):
    return m.lire_journal(env / "etat")


def quotidien(env, cfg=None, ok=True, envoyes=None, jour=JOUR):
    envoyes = [] if envoyes is None else envoyes
    cfg = cfg or m.lire_config(env / "absente.toml")
    cfg["nom_box"] = "gk2"
    r = m.quotidien(cfg, env / "etat", envoyer=lambda t: (envoyes.append(t), (ok, "envoye" if ok else "trop_de_sms"))[1],
                    tourne=lambda u: False, aujourdhui=jour)
    return r, envoyes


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


def test_collecte_banc_rouge_dans_le_journal_sans_envoi(env):
    c, _ = collecteur(env)
    rapport(env, "s-r", techniques=["T1037.004"])
    ajouter(env / "audit.log", ligne_banc(session="r"), ligne_banc(session="r"))
    assert c.tour() == [{"type": "banc_rouge", "cle": "banc:banc-20261209120000-abcdef12"}]  # même passage : une fois
    j = jdj(env)
    assert j["compteurs"]["banc_rouge"] == 1 and j["evenements"][-1]["type"] == "banc_rouge"
    assert audits(env) == []  # la collecte n'envoie ni n'audite d'envoi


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


def test_bans_comptes_par_source_sans_ip(env):
    c, h = collecteur(env)
    ajouter(env / "bans.jsonl", *[{"ip": f"198.51.100.{i}", "cat": "scan", "sev": "high", "at": int(h.t), "exp": 0,
                                   "action": "ban"} for i in range(12)])
    ajouter(env / "audit.log", {"module": "sas-telnet", "action": "ban_malware", "resultat": "applique",
                                "ip": "198.51.100.7", "sha256": SHA})
    c.tour()
    j = jdj(env)
    assert j["compteurs"]["ban_waf"] == 12 and j["compteurs"]["ban_sas"] == 1
    brut = (env / "etat" / "journal.json").read_text()
    assert "198.51.100" not in brut and SHA not in brut


def test_compactage_waf_ne_rejoue_pas(env):
    c, h = collecteur(env)
    ajouter(env / "bans.jsonl", {"ip": "a", "at": int(h.t), "action": "ban"})
    c.tour()
    # compactage : nouveau fichier (inode neuf) qui reprend l'ancien ban
    neuf = env / "bans.neuf"
    ajouter(neuf, {"ip": "a", "at": int(h.t), "action": "ban"}, {"ip": "a", "at": int(h.t), "action": "ban"})
    os.replace(neuf, env / "bans.jsonl")
    c.tour()
    assert jdj(env)["compteurs"]["ban_waf"] == 1


# ── déclencheur 3 : unités ───────────────────────────────────────────────────────────────────────────────────────

def test_panne_attente_puis_jugee(env):
    c, h = collecteur(env)
    assert m.noter_panne("nginx.service", env / "etat", horloge=h)
    assert not m.noter_panne("../x.service", env / "etat")
    c.delai_panne = m.DELAI_PANNE_S
    c.tour()
    assert jdj(env)["compteurs"]["panne"] == 0 and len(jdj(env)["attente"]) == 1  # Restart= peut encore agir
    h.t += m.DELAI_PANNE_S
    c.tour()
    j = jdj(env)
    assert j["compteurs"]["panne"] == 1 and j["unites"] == {"nginx.service": 1} and j["attente"] == []


def test_panne_reprise_laisse_la_journee_vide(env):
    """RuntimeMaxSec= (recyclage prévu de waf-ng) : échec « timeout » puis relance → reprise, aucun SMS."""
    c, h = collecteur(env)
    c.delai_panne, c.tourne = m.DELAI_PANNE_S, (lambda u: True)
    m.noter_panne("secubox-waf-ng.service", env / "etat", horloge=h)
    h.t += m.DELAI_PANNE_S
    c.tour()
    j = jdj(env)
    assert j["compteurs"]["panne_reprise"] == 1 and j["compteurs"]["panne"] == 0 and m.journee_vide(j)
    assert quotidien(env) == ("vide", [])


def test_panne_n_envoie_rien(env, monkeypatch):
    monkeypatch.setattr(m, "envoyer_sms", lambda *a, **k: pytest.fail("aucun envoi depuis panne"))
    assert m.main(["panne", "nginx.service"]) == 0
    assert jdj(env)["attente"][0]["unite"] == "nginx.service" and audits(env) == []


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


# ── résumé quotidien et plafond ──────────────────────────────────────────────────────────────────────────────────

def test_journee_vide_rien_envoye(env):
    collecteur(env)
    assert quotidien(env) == ("vide", [])
    assert audits(env) == []


def test_un_seul_sms_resume_puis_journal_vide(env):
    c, h = collecteur(env)
    ajouter(env / "bans.jsonl", *[{"ip": "x", "at": int(h.t), "action": "ban"}] * 7)
    m.noter_panne("nginx.service", env / "etat", horloge=h)
    m.noter_panne("unbound.service", env / "etat", horloge=h)
    m.noter_panne("nginx.service", env / "etat", horloge=h)
    c.tour()
    r, envoyes = quotidien(env)
    assert r == "envoye" and len(envoyes) == 1
    assert envoyes[0] == "SecuBox gk2 13/12: bans waf 7 sas 0; pannes 3 (nginx, unbound)"
    assert m.journee_vide(jdj(env)) and jdj(env)["unites"] == {}
    a = audits(env)[-1]
    assert a["evenement"] == "sms_envoye" and a["type"] == "quotidien" and a["compteurs"]["ban_waf"] == 7


def test_par_jour_1_en_dur(env):
    cfg = m.lire_config(env / "absente.toml")
    cfg["plafonds"]["par_jour"] = 50  # ignoré
    c, h = collecteur(env)
    m.noter_panne("nginx.service", env / "etat", horloge=h)
    c.tour()
    assert quotidien(env, cfg)[0] == "envoye"
    m.noter_panne("haproxy.service", env / "etat", horloge=h)
    c.tour()
    r, envoyes = quotidien(env, cfg)
    assert (r, envoyes) == ("refuse_par_jour", [])
    a = audits(env)[-1]
    assert a["evenement"] == "sms_refuse" and a["raison"] == "par_jour" and a["par_jour"] == 1
    assert jdj(env)["compteurs"]["panne"] == 1  # gardé pour le lendemain
    r, envoyes = quotidien(env, cfg, jour=datetime(2026, 12, 14, 20, 0, tzinfo=timezone.utc))
    assert r == "envoye" and envoyes[0].startswith("SecuBox gk2 ")


def test_echec_garde_le_journal_et_compte_le_jour(env):
    c, h = collecteur(env)
    m.noter_panne("nginx.service", env / "etat", horloge=h)
    c.tour()
    assert quotidien(env, ok=False)[0] == "echec"
    assert jdj(env)["compteurs"]["panne"] == 1
    assert audits(env)[-1]["evenement"] == "sms_echec"
    assert quotidien(env)[0] == "refuse_par_jour"  # pas de second essai le même jour (quota Free)


def test_resume_periode_sur_plusieurs_jours():
    j = m.journal_vide()
    j["compteurs"]["panne"] = 1
    j["depuis"] = "2026-12-11T12:00:00+00:00"
    assert m.resume(j, "gk2", JOUR).startswith("SecuBox gk2 11/12-13/12: pannes 1")


def test_resume_160_caracteres_unites_tronquees():
    j = m.journal_vide()
    j["compteurs"].update(ban_waf=123456, ban_sas=789, banc_rouge=3, panne=40)
    j["unites"] = {f"secubox-module-tres-long-{i:02d}.service": 1 for i in range(30)}
    t = m.resume(j, "gk2", JOUR)
    assert len(t) <= m.RESUME_MAX and t.endswith(")") and "+" in t and m.texte_sur(t)
    assert t.isascii()


def test_pannes_en_attente_gardees_apres_envoi(env):
    c, h = collecteur(env)
    ajouter(env / "bans.jsonl", {"ip": "x", "at": int(h.t), "action": "ban"})
    c.tour()
    m.noter_panne("nginx.service", env / "etat", horloge=lambda: 4e9)  # trop récente pour être jugée
    assert quotidien(env)[0] == "envoye"
    assert [a["unite"] for a in jdj(env)["attente"]] == ["nginx.service"]


def test_journal_borne(env):
    d = env / "etat"
    m.noter(d, [{"type": "banc_rouge", "cle": f"banc:p{i}"} for i in range(m.EVENEMENTS_MAX + 15)])
    j = jdj(env)
    assert len(j["evenements"]) == m.EVENEMENTS_MAX and j["perdus"] == 15
    assert j["compteurs"]["banc_rouge"] == m.EVENEMENTS_MAX + 15
    for i in range(m.UNITES_MAX + 5):
        m.noter(d, [{"type": "panne", "unite": f"u{i}.service"}])
    assert len(jdj(env)["unites"]) == m.UNITES_MAX


def test_journal_invalide_relu_vide(env):
    (env / "etat" / "journal.json").write_text("{pas du json")
    assert m.journee_vide(jdj(env))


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
    c, h = collecteur(env)
    m.noter_panne("nginx.service", env / "etat", horloge=h)
    c.tour()
    m.quotidien(m.lire_config(env / "absente.toml"), env / "etat", envoyer=lambda t: m.envoyer_sms(t, ouvrir=ouvrir),
                tourne=lambda u: False, aujourdhui=JOUR)
    assert calls
    tout = (env / "audit.log").read_text() + capsys.readouterr().err
    for f in (env / "etat").iterdir():
        tout += f.read_text()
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
    c, _ = collecteur(env)
    os.replace(env / "audit.log", env / "audit.log.1")
    rapport(env, "s-rot", techniques=["T1053.003"])
    ajouter(env / "audit.log", ligne_banc(session="rot"))
    assert c.tour()[0]["type"] == "banc_rouge"


def test_premier_passage_ne_rejoue_pas(env):
    rapport(env, "s-ancien", techniques=["T1053.003"])
    ajouter(env / "audit.log", ligne_banc(session="ancien"))
    collecteur(env)
    assert m.journee_vide(jdj(env))


def test_etat_persiste_entre_passages(env):
    c, h = collecteur(env)
    rapport(env, "s-p", techniques=["T1053.003"])
    ajouter(env / "audit.log", ligne_banc(session="p"))
    c.tour()
    c2 = m.Collecteur(c.cfg, env / "etat", horloge=h, tourne=lambda u: False)
    ajouter(env / "audit.log", ligne_banc(session="p"))
    assert c2.tour() == [] and jdj(env)["compteurs"]["banc_rouge"] == 1


def test_inactif(env):
    cfg = m.lire_config(env / "absente.toml")
    cfg["actif"] = False
    c, h = collecteur(env, cfg)
    m.noter_panne("nginx.service", env / "etat", horloge=h)
    ajouter(env / "bans.jsonl", {"ip": "x", "at": int(h.t), "action": "ban"})
    assert c.tour() == [] and m.journee_vide(jdj(env)) and jdj(env)["attente"] == []


def test_collecte_et_quotidien_refusent_root(monkeypatch):
    monkeypatch.setattr(m.os, "geteuid", lambda: 0)
    assert m.main(["collecte"]) == 1 and m.main(["quotidien"]) == 1


def test_plus_de_commande_d_envoi_immediat():
    assert m.main(["demon"]) == 2 and m.main(["test"]) == 2
    assert not hasattr(m, "Demon") and not hasattr(m, "Limiteur")


def test_config_paquet_sans_secret():
    t = (RACINE / "conf" / "alertes-sms.toml").read_text()
    cfg = m.lire_config(RACINE / "conf" / "alertes-sms.toml")
    assert cfg["plafonds"] == {"par_jour": 1} and "seuil" not in cfg["bans"]
    assert not any(x.split("=")[0].strip() in ("cle", "pass", "utilisateur") for x in t.splitlines())


def test_unites_durcies_et_apparmor():
    for n in ("secubox-alertes-sms-collecte.service", "secubox-alertes-sms-quotidien.service",
              "secubox-alertes-sms-panne@.service"):
        u = (RACINE / "systemd" / n).read_text()
        for d in ("User=secubox-alertes-sms", "NoNewPrivileges=yes", "ProtectSystem=strict", "UMask=0027",
                  "AppArmorProfile=secubox-alertes-sms", "StateDirectory=secubox-alertes-sms\n", "MemoryMax=",
                  "Type=oneshot"):
            assert d in u, (n, d)
    p = (RACINE / "apparmor" / "secubox-alertes-sms").read_text()
    assert "/var/log/secubox/audit.log w," in p and "audit.log a" not in p
    assert "/var/lib/secubox-alertes-sms/** rwk," in p


def test_minuteurs_et_plus_de_demon():
    assert not (RACINE / "systemd" / "secubox-alertes-sms.service").exists()
    q = (RACINE / "systemd" / "secubox-alertes-sms-quotidien.timer").read_text()
    assert "OnCalendar=*-*-* 20:00:00" in q and "Persistent=true" in q
    c = (RACINE / "systemd" / "secubox-alertes-sms-collecte.service").read_text()
    assert "PrivateNetwork=yes" in c and "RestrictAddressFamilies=AF_UNIX\n" in c and "IPAddressDeny=any" in c


def test_postinst_migre_sans_reactiver_l_envoi_immediat():
    t = (RACINE / "debian" / "postinst").read_text()
    assert "enable --now secubox-alertes-sms.service" not in t and "try-restart secubox-alertes-sms.service" not in t
    assert "disable secubox-alertes-sms.service" in t
    for x in ("enable --now secubox-alertes-sms-collecte.timer", "enable --now secubox-alertes-sms-quotidien.timer",
              "unmask --runtime secubox-alertes-sms-panne@.service",
              "grep -qx 'ExecStart=/usr/sbin/secubox-alertes-sms panne %i'"):
        assert x in t, x
    u = (RACINE / "systemd" / "secubox-alertes-sms-panne@.service").read_text()
    assert "ExecStart=/usr/sbin/secubox-alertes-sms panne %i\n" in u
    r = (RACINE / "debian" / "rules").read_text()
    assert "secubox-alertes-sms.service " not in r and "quotidien.timer" in r and "collecte.timer" in r
