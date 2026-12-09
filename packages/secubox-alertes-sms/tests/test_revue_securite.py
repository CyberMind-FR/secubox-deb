# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Revue de sécurité de la PR #4628 (0.1.1, ref #4626) : secret, TLS sans redirection, recul, bornes, ACL, profils."""
import os

import pytest

from test_alertes_sms import RACINE, Horloge, ajouter, audits, demon, env, ligne_banc, m, rapport  # noqa: F401


def test_secret_hors_root_refuse(env, monkeypatch):  # noqa: F811
    monkeypatch.setattr(m, "UID_SECRET", os.getuid() + 1)
    with pytest.raises(m.ErreurSecret, match="hors de root"):
        m.lire_secret()


def test_secret_inscriptible_groupe_refuse(env):  # noqa: F811
    (env / "free-sms.toml").chmod(0o660)
    with pytest.raises(m.ErreurSecret, match="au-delà"):
        m.lire_secret()


def test_ouvreur_sans_redirection_ni_proxy():
    o = m.ouvreur()
    assert {type(h).__name__ for h in o.handlers} == {"HTTPSHandler"}
    ctx = o.handlers[0]._context
    assert ctx.verify_mode.name == "CERT_REQUIRED" and ctx.check_hostname


def test_audit_en_ajout_seul(env, monkeypatch):  # noqa: F811
    drapeaux = []
    vrai = os.open
    monkeypatch.setattr(m.os, "open", lambda p, f, *a: (drapeaux.append(f), vrai(p, f, *a))[1])
    m.auditer("essai")
    assert drapeaux[0] & os.O_APPEND and drapeaux[0] & os.O_WRONLY and not drapeaux[0] & os.O_TRUNC


def test_echec_recul_et_dedup(env):  # noqa: F811
    d, envoyes, h = demon(env, ok=False)
    m.noter_panne("nginx.service", env / "etat")
    assert d.tour() == ["echec"]
    assert d.pause_jusqua == h.t + 600
    m.noter_panne("nginx.service", env / "etat")
    m.noter_panne("haproxy.service", env / "etat")
    assert sorted(d.tour()) == ["doublon", "pause"]  # même alerte : dédup ; autre : retenue pendant le recul
    assert len(envoyes) == 1
    h.t += 601
    d.tour()  # les retenues partent en un SMS, qui échoue encore : recul doublé
    assert d.pause_s == 1200 and len(envoyes) == 2


def test_recul_remis_a_zero_par_succes(env):  # noqa: F811
    d, _, h = demon(env)
    d.apres_envoi(False, "service_inactif_ou_identifiants", h.t)
    d.apres_envoi(True, "envoye", h.t)
    assert d.pause_jusqua == 0 and d.pause_s == 0


@pytest.mark.parametrize("ph,pj,attendu", [(0, 0, (1, 1)), (500, 9999, (30, 100)), ("x", None, (6, 20))])
def test_plafonds_bornes(env, ph, pj, attendu):  # noqa: F811
    cfg = m.lire_config(env / "absente.toml")
    cfg["plafonds"].update(par_heure=ph, par_jour=pj)
    d = m.Demon(cfg, env / "etat", envoyer=lambda t: (True, "envoye"), horloge=Horloge())
    assert (d.limiteur.par_heure, d.limiteur.par_jour) == attendu


def test_appliquer_unites_refuse_lien(tmp_path):
    cible = tmp_path / "ailleurs"
    cible.mkdir()
    (tmp_path / "nginx.service.d").symlink_to(cible)
    with pytest.raises(ValueError, match="lien"):
        m.appliquer_unites(m.lire_config(tmp_path / "absente.toml"), tmp_path)
    assert not list(cible.iterdir())


@pytest.mark.skipif(os.geteuid() == 0, reason="root lit tout")
def test_bans_illisible_signale_une_fois(env):  # noqa: F811
    d, _, _ = demon(env)
    (env / "bans.jsonl").chmod(0)
    d.tour()
    d.tour()
    assert [a["evenement"] for a in audits(env)].count("source_illisible") == 1


@pytest.mark.skipif(os.geteuid() == 0, reason="root lit tout")
def test_rapport_banc_illisible_repris(env):  # noqa: F811
    d, envoyes, _ = demon(env)
    rapport(env, "s-acl", techniques=["T1053.003"])
    (env / "rapports" / "s-acl.json").chmod(0)
    (env / "rapports" / "s-acl.resume.json").chmod(0)
    ajouter(env / "audit.log", ligne_banc(session="acl"))
    assert d.tour() == [] and d.attente_banc
    for n in ("s-acl.json", "s-acl.resume.json"):
        (env / "rapports" / n).chmod(0o640)  # le minuteur « acl » a repris les ACL
    assert d.tour() == ["envoye"] and not d.attente_banc


def test_reprendre_acl_fichiers_reguliers_seuls(tmp_path):
    f = tmp_path / "bans.jsonl"
    f.write_text("")
    (tmp_path / "lien.json").symlink_to(f)
    (tmp_path / "dossier.json").mkdir()
    appels = []
    n = m.reprendre_acl([f, tmp_path / "lien.json", tmp_path / "dossier.json", tmp_path / "absent"],
                        executer=lambda a, **k: appels.append((a, k)))
    assert n == 1
    a, k = appels[0]
    assert a == ["setfacl", "--physical", "-m", "u:secubox-alertes-sms:r--", "--", str(f)]
    assert k["check"] and k["timeout"]


def test_aucune_acl_par_defaut_dans_les_scripts():
    for n in ("postinst", "postrm"):
        t = (RACINE / "debian" / n).read_text()
        assert "setfacl -d" not in t and " -d -m" not in t, n


def test_postinst_secret_par_acl_sans_chgrp():
    t = (RACINE / "debian" / "postinst").read_text()
    assert "chgrp" not in t and 'acl_lien_refuse r-- "$F"' in t


def test_postrm_retire_acl_et_restaure_secret():
    t = (RACINE / "debian" / "postrm").read_text()
    for x in ("setfacl", "-x", "chmod 0600", "deluser", "50-secubox-alertes-sms.conf", "daemon-reload"):
        assert x in t, x


def test_profil_panne_minimal():
    p = (RACINE / "apparmor" / "secubox-alertes-sms-panne").read_text()
    assert "secrets" not in p and "network" not in p and "audit.log" not in p and "/var/lib/secubox/waf" not in p
    assert "/var/lib/secubox/alertes-sms/pannes/* w," in p
    u = (RACINE / "systemd" / "secubox-alertes-sms-panne@.service").read_text()
    assert "AppArmorProfile=secubox-alertes-sms-panne" in u


def test_unite_principale_durcie():
    u = (RACINE / "systemd" / "secubox-alertes-sms.service").read_text()
    for d in ("SystemCallFilter=@system-service", "ProtectProc=invisible", "ProcSubset=pid",
              "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6"):
        assert d in u
