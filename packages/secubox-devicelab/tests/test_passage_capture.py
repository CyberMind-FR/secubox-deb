# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""Capture vivante, mode 1 (ref #4650) : demande à usage unique, preuves isolement puis Tor AVANT l'armement,
désarmement systématique dans le finally, une reconnexion C2 après redémarrage, C2 muet ⇒ aucun scénario."""
import json
import os
import time
from pathlib import Path

import pytest

from devicelab import autorise, passage

PKG = Path(__file__).resolve().parents[1]
MODELE = "camera-arm-openipc"
IDENT = "20261210120000-0123abcd"
DEST = "8.8.4.4:4444"
EXEC = '77 1700000001.000001 execve("/etc/init.d/S99bot", ["S99bot"], 0x0) = 0\n'
CONNECT = ('77 1700000002.000001 connect(3, {sa_family=AF_INET, sin_port=htons(4444), '
           'sin_addr=inet_addr("8.8.4.4")}, 16) = -1 EINPROGRESS\n')


def _session(p: Path) -> Path:
    p.write_text("\n".join(json.dumps(x) for x in (
        {"type": "debut", "session": "s1", "decor": "arm7", "t": "2026-12-10T00:00:00Z"},
        {"type": "commande", "commande": "echo x > /etc/init.d/S99bot", "t": "2026-12-10T00:00:01Z"},
    )) + "\n")
    return p


def _echange(dossier: Path, n: int, origine: str | None, debut: str = "2026-12-10T12:00:00Z") -> None:
    (dossier / "c2").mkdir(exist_ok=True)
    seg = [{"t": 0, "sens": "recu", "octets": 4, "donnees": "aGVsbA=="}]
    if origine:
        seg.append({"t": 5, "sens": "envoye", "octets": 4, "origine": origine, "donnees": "UElORw=="})
    (dossier / "c2" / f"{n:03d}-8.8.4.4_4444.echange.json").write_text(json.dumps(
        {"format": "secubox-sas-banc/c2-echange/1", "debut": debut, "duree_ms": 10, "port": 4444,
         "mode": "relais_tor", "relais": "ok", "recus": 4, "envoyes": 4 if origine else 0, "segments": seg}))


@pytest.fixture
def env(tmp_path, chemins, faux_ctl, monkeypatch):
    monkeypatch.setattr(passage, "MODELES", PKG / "modeles.d")
    monkeypatch.setattr(passage, "_port_ouvert", lambda a, p: True)
    monkeypatch.setattr(passage, "VEILLE_PAS", 0.02)
    monkeypatch.setattr(passage, "OBSERVATION_REDEMARRAGE", 0.1)
    faux = Path(os.environ["FAUX_DIR"])

    def rejouer_factory(trace="", origine="relais", ecrit=True, appel_c2=True):
        def rejouer(cible, info, duree, repere):
            if ecrit:
                (delta,) = chemins.clones.glob("devlab-*/overlay/delta")
                (delta / "etc/init.d").mkdir(parents=True)
                (delta / "etc/init.d/S99bot").write_text("bot")
            (faux / "trace.txt").write_text(trace)
            if appel_c2:
                _echange(chemins.passages / IDENT, 1, origine)
            return {"etapes": []}
        return rejouer

    class E:
        c = chemins
        ctl = faux_ctl
        session = _session(tmp_path / "ok.jsonl")
        racine_etat = chemins.passages.parent
        fabrique = staticmethod(rejouer_factory)

        @staticmethod
        def verbes():
            return faux_ctl.verbes

        @staticmethod
        def audits():
            return [v[1:] for v in faux_ctl.verbes if v[0] == "audit"]

        @staticmethod
        def rapport():
            return json.loads((chemins.passages / IDENT / "rapport.json").read_text())

        @staticmethod
        def passer(tor=True, **kw):
            return passage.passer_capture(MODELE, E.session, IDENT, chemins=chemins, preuve_tor=lambda: tor, **kw)
    monkeypatch.setattr(passage.rejeu_reseau, "rejouer", rejouer_factory())
    return E


def _noms(env):
    return [v[0] for v in env.verbes()]


def test_capture_refuse_sans_preuve_tor(env):
    autorise.poser(env.c.run, IDENT, DEST)
    with pytest.raises(passage.ErreurDevicelab) as e:
        env.passer(tor=False)
    assert e.value.raison == "preuve_tor"
    assert ["devicelab_refus", IDENT, "preuve_tor"] in env.audits()
    noms = _noms(env)
    assert "c2-armer" not in noms and "creer" not in noms
    assert noms.index("preuve") < noms.index("c2-desarmer")  # désarmé quand même (idempotent)
    assert (env.c.run / autorise.FICHIER).exists()  # demande non consommée : le relais n'a jamais été armé
    assert json.loads((env.c.run / "c2.json").read_text()) == {"reponse": "rien"}


def test_preuve_isolement_avant_tor_et_armement_apres_consommation(env, monkeypatch):
    monkeypatch.setenv("FAUX_SUDO_ECHEC", "preuve")
    vus = []
    autorise.poser(env.c.run, IDENT, DEST)
    with pytest.raises(passage.ErreurDevicelab) as e:
        passage.passer_capture(MODELE, env.session, IDENT, chemins=env.c, preuve_tor=lambda: vus.append(1) or True)
    assert e.value.raison == "preuve_isolement" and vus == []
    assert "c2-armer" not in _noms(env) and "c2-desarmer" in _noms(env)


def test_autorisation_usage_unique_et_expiration(tmp_path):
    autorise.poser(tmp_path, IDENT, DEST)
    with pytest.raises(passage.ErreurDevicelab) as e:
        autorise.poser(tmp_path, IDENT, DEST)
    assert e.value.raison == "autorisation_en_attente"
    a = autorise.consommer(tmp_path, IDENT)
    assert a["destination"] == DEST and not autorise.expiree(a)
    with pytest.raises(passage.ErreurDevicelab) as e:
        autorise.consommer(tmp_path, IDENT)  # rejouée
    assert e.value.raison == "autorisation_absente"
    t0 = time.time() - autorise.EXPIRATION - 1
    autorise.poser(tmp_path, IDENT, DEST, maintenant=t0)
    with pytest.raises(passage.ErreurDevicelab) as e:
        autorise.consommer(tmp_path, IDENT)
    assert e.value.raison == "autorisation_expiree"
    autorise.poser(tmp_path, IDENT, DEST)
    with pytest.raises(passage.ErreurDevicelab) as e:
        autorise.consommer(tmp_path, "20261210120000-ffffffff")  # liée à l'identifiant
    assert e.value.raison == "autorisation_autre_passage"
    assert not (tmp_path / autorise.FICHIER).exists()  # consommée même refusée
    for ident, dest in ((IDENT, "192.168.1.1:23"), (IDENT, "c2.exemple:23"), (IDENT, "8.8.4.4:23\nx"),
                        ("../x", DEST)):
        with pytest.raises(passage.ErreurDevicelab):
            autorise.poser(tmp_path, ident, dest)
    (tmp_path / "ailleurs.json").write_text(json.dumps({"passage": IDENT, "destination": DEST,
                                                        "pose_a": int(time.time())}))
    os.symlink(tmp_path / "ailleurs.json", tmp_path / autorise.FICHIER)
    with pytest.raises(passage.ErreurDevicelab) as e:
        autorise.consommer(tmp_path, IDENT)  # lien : jamais suivi
    assert e.value.raison == "autorisation_illisible"


def test_capture_ordre_et_armement(env):
    autorise.poser(env.c.run, IDENT, DEST)
    env.passer()
    noms = _noms(env)
    assert noms.index("preuve") < noms.index("c2-armer") < noms.index("creer")
    assert ["c2-armer", IDENT, DEST, "relais"] in env.verbes()
    tout = env.verbes()
    assert tout.index(["audit", "devicelab_passage", IDENT, "c2_autorisation_consommee"]) < \
        tout.index(["c2-armer", IDENT, DEST, "relais"])
    assert ["c2-desarmer", IDENT, "fin_passage"] == [v for v in env.verbes() if v[0] == "c2-desarmer"][-1]
    assert json.loads((env.c.run / "c2.json").read_text()) == {"reponse": "rien"}
    assert not (env.c.run / autorise.FICHIER).exists()


def test_sans_autorisation_jamais_arme(env):
    with pytest.raises(passage.ErreurDevicelab) as e:
        env.passer()
    assert e.value.raison == "autorisation_absente"
    assert ["devicelab_refus", IDENT, "autorisation_absente"] in env.audits()
    assert "c2-armer" not in _noms(env) and "c2-desarmer" in _noms(env)


def test_desarmement_dans_finally_meme_sur_erreur(env, monkeypatch):
    autorise.poser(env.c.run, IDENT, DEST)

    def boum(*a, **k):
        raise RuntimeError("panne")
    monkeypatch.setattr(passage, "_passer_verrouille", boum)
    with pytest.raises(RuntimeError):
        env.passer()
    assert "c2-armer" in _noms(env)
    assert [v for v in env.verbes() if v[0] == "c2-desarmer"][-1] == ["c2-desarmer", IDENT, "erreur"]
    assert json.loads((env.c.run / "c2.json").read_text()) == {"reponse": "rien"}  # relais inactif


def test_desarmement_echoue_audite(env, monkeypatch):
    monkeypatch.setenv("FAUX_SUDO_ECHEC", "c2-desarmer")
    autorise.poser(env.c.run, IDENT, DEST)
    env.passer()
    assert ["devicelab_alerte", IDENT, "c2_desarmement_echoue"] in env.audits()


def test_une_reconnexion_apres_redemarrage_puis_desarme(env, monkeypatch):
    autorise.poser(env.c.run, IDENT, DEST)
    reglages = []
    vrai = passage.c2.ecrire_reglage

    def noter(run, reponse, script=None, relais=None):
        reglages.append((_noms(env).count("redemarrer"), relais))
        vrai(run, reponse, script, relais)
    monkeypatch.setattr(passage.c2, "ecrire_reglage", noter)
    env.passer()
    actifs = [(n, r["connexions"]) for n, r in reglages if r and r.get("actif")]
    assert actifs == [(0, 1), (1, 2)]  # une connexion avant, LA reconnexion seulement après le redémarrage
    noms = _noms(env)
    assert noms.index("redemarrer") < noms.index("c2-desarmer") < noms.index("detruire")
    assert [v for v in env.verbes() if v[0] == "c2-desarmer"][0] == ["c2-desarmer", IDENT, "redemarrage_observe"]
    assert reglages[-1] == (1, None)


def test_infection_persistante_exige_rappel_c2(env, monkeypatch):
    autorise.poser(env.c.run, IDENT, DEST)
    # Fenêtre large (le faux traceur est un sous-processus Python : 0,1 s ne suffit pas sur un hôte chargé) ; il
    # termine dès sa ligne écrite, donc trace2.wait() rend la main tout de suite et le test reste rapide.
    monkeypatch.setattr(passage, "OBSERVATION_REDEMARRAGE", 2.0)
    monkeypatch.setattr(passage.rejeu_reseau, "rejouer", env.fabrique(trace=EXEC))
    env.passer()
    r = env.rapport()
    assert [x["persistance_prouvee"] for x in r["persistance"]] == [True]
    assert r["rappel_c2_apres_redemarrage"] is False and r["infection_persistante"] is False


def test_infection_persistante_avec_rappel_c2(env, monkeypatch):
    autorise.poser(env.c.run, IDENT, DEST)
    # Fenêtre large (le faux traceur est un sous-processus Python : 0,1 s ne suffit pas sur un hôte chargé) ; il
    # termine dès sa ligne écrite, donc trace2.wait() rend la main tout de suite et le test reste rapide.
    monkeypatch.setattr(passage, "OBSERVATION_REDEMARRAGE", 2.0)
    monkeypatch.setattr(passage.rejeu_reseau, "rejouer", env.fabrique(trace=EXEC + CONNECT))
    env.passer()
    r = env.rapport()
    assert r["rappel_c2_apres_redemarrage"] is True and r["infection_persistante"] is True


def test_rappel_sans_fichier_persistant_ne_compte_pas():
    autre = CONNECT.replace("77 ", "88 ", 1)
    assert passage._rappel_c2(EXEC + autre, DEST, ["/etc/init.d/S99bot"]) is False
    assert passage._rappel_c2(EXEC + CONNECT.replace("4444", "4445"), DEST, ["/etc/init.d/S99bot"]) is False
    assert passage._rappel_c2(EXEC + CONNECT, DEST, []) is False


def test_c2_muet_aucun_scenario(env, monkeypatch):
    autorise.poser(env.c.run, IDENT, DEST)
    monkeypatch.setattr(passage.rejeu_reseau, "rejouer", env.fabrique(origine=None))
    env.passer()
    r = env.rapport()
    assert r["c2_dialogue"] == passage.C2_MUET and r["c2_scenario"] is None
    assert not (env.racine_etat / "scenarios").exists()


def test_c2_puits_seul_est_muet(env, monkeypatch):
    autorise.poser(env.c.run, IDENT, DEST)
    monkeypatch.setattr(passage.rejeu_reseau, "rejouer", env.fabrique(origine="puits"))
    env.passer()
    assert env.rapport()["c2_dialogue"] == passage.C2_MUET


def test_capture_dialogue_relaye_scenario_compteurs_ordre(env, monkeypatch):
    monkeypatch.setenv("FAUX_COMPTEURS", json.dumps({
        "devlab_forward_sortant": {"paquets": 0, "octets": 0}, "devlab_hors_pont": {"paquets": 0, "octets": 0},
        "devlab_tor_c2": {"paquets": 1, "octets": 4}}))
    autorise.poser(env.c.run, IDENT, DEST)
    d = env.passer()
    r = env.rapport()
    assert r["c2_dialogue"] == "relaye" and r["c2_relais_connexions"] == 1
    assert r["c2_scenario"].startswith(f"scenarios/{MODELE}/s-") and (env.racine_etat / r["c2_scenario"]).is_file()
    assert oct((env.racine_etat / r["c2_scenario"]).stat().st_mode & 0o777) == "0o640"
    assert r["fuite"] is False and r["ecart"] is False and r["octets_sortis"] == 0 and r["octets_tor_c2"] == 4
    assert r["octets_sortis_source"] == "nft" and "trace_tronquee" in r and "ordre_attaque" in r
    assert oct((d / "rapport.json").stat().st_mode & 0o777) == "0o640"


def test_fuite_auditee(env, monkeypatch):
    monkeypatch.setenv("FAUX_COMPTEURS", json.dumps({
        "devlab_forward_sortant": {"paquets": 1, "octets": 60}, "devlab_hors_pont": {"paquets": 0, "octets": 0},
        "devlab_tor_c2": {"paquets": 1, "octets": 4}}))
    autorise.poser(env.c.run, IDENT, DEST)
    env.passer()
    assert env.rapport()["fuite"] is True
    assert ["devicelab_alerte", IDENT, "fuite_hors_tor"] in env.audits()


def test_ident_invalide_refuse(env):
    with pytest.raises(passage.ErreurDevicelab) as e:
        passage.passer_capture(MODELE, env.session, "x;rm", chemins=env.c, preuve_tor=lambda: True)
    assert e.value.raison == "passage_invalide" and "c2-armer" not in _noms(env)


def test_est_tor_faux_sans_socks():
    assert passage.est_tor(port=1, delai=0.5) is False


def _armer_reste(env):
    """État d'un passage tué (SIGKILL) : c2.json relais actif laissé en place."""
    (env.c.run / "c2.json").write_text(json.dumps({"reponse": "rien", "relais": {
        "actif": True, "destination": DEST, "socks": "127.0.0.1:9059"}}))


@pytest.mark.parametrize("lot", ["lot1", "capture"])
def test_passage_tue_le_suivant_purge_d_abord(env, lot):
    _armer_reste(env)
    if lot == "lot1":
        passage.passer(MODELE, env.session, chemins=env.c)
    else:
        autorise.poser(env.c.run, IDENT, DEST)
        env.passer()
    noms = _noms(env)
    assert noms[0] == "c2-purger" and env.verbes()[0] == ["c2-purger", "debut_passage"]
    assert noms.index("c2-purger") < noms.index("preuve") < noms.index("creer")
    assert json.loads((env.c.run / "c2.json").read_text()) == {"reponse": "rien"}


@pytest.mark.parametrize("lot", ["lot1", "capture"])
def test_purge_echouee_annule_le_passage(env, monkeypatch, lot):
    monkeypatch.setenv("FAUX_SUDO_ECHEC", "c2-purger")
    _armer_reste(env)
    autorise.poser(env.c.run, IDENT, DEST)
    with pytest.raises(passage.ErreurDevicelab) as e:
        if lot == "lot1":
            passage.passer(MODELE, env.session, chemins=env.c)
        else:
            env.passer()
    assert e.value.raison == "c2_purge"
    assert "creer" not in _noms(env) and "c2-armer" not in _noms(env)
    assert ["devicelab_refus", "-", "c2_purge"] in env.audits()
    assert json.loads((env.c.run / "c2.json").read_text()) == {"reponse": "rien"}  # réglage remis quand même


def test_sans_appel_c2_avant_redemarrage_une_seule_apres(env, monkeypatch):
    autorise.poser(env.c.run, IDENT, DEST)
    monkeypatch.setattr(passage.rejeu_reseau, "rejouer", env.fabrique(appel_c2=False))
    reglages = []
    vrai = passage.c2.ecrire_reglage

    def noter(run, reponse, script=None, relais=None):
        reglages.append((_noms(env).count("redemarrer"), relais))
        vrai(run, reponse, script, relais)
    monkeypatch.setattr(passage.c2, "ecrire_reglage", noter)
    env.passer()
    actifs = [(n, r["connexions"]) for n, r in reglages if r and r.get("actif")]
    assert actifs == [(0, 1), (1, 1)]  # aucune prise avant : UNE seule connexion relayée en tout, après redémarrage


def test_service_demande_purge_a_l_arret():
    u = (PKG / "systemd/secubox-devicelab-demande.service").read_text()
    assert "ExecStopPost=+/usr/sbin/secubox-devicelabctl c2-purger arret_service" in u
    pu = (PKG / "systemd/secubox-devicelab-puits.service").read_text()
    assert "-c2-autorise /run/secubox-devicelab-c2" in pu


def test_unite_puits_drapeaux_figes():
    """Unité du puits DeviceLab : canal C2 19998 (= dnat nft vers 10.102.0.1:19998, accepté en entrée) et
    autorisations root exigées."""
    u = (PKG / "systemd/secubox-devicelab-puits.service").read_text()
    (ligne,) = [x for x in u.splitlines() if x.startswith("ExecStart=")]
    assert ligne.split() == ["ExecStart=/usr/sbin/sbx-banc-puits", "-adresse", "10.102.0.1", "-etat", "/data/devicelab",
                             "-run", "/run/secubox-devicelab", "-c2-autorise", "/run/secubox-devicelab-c2",
                             "-canal-c2", "19998"]
    nft = (PKG / "nft/secubox-devicelab.nft").read_text()
    assert "dnat ip to 10.102.0.1:19998" in nft and "19998, 19999 } accept" in nft


# --- Tâche 12 : geste « couper » du propriétaire (POST /c2/couper → c2-coupe.json lié à l'identifiant) ---

def test_coupe_avant_armement_refuse_le_passage(env):
    from devicelab import geste
    autorise.poser(env.c.run, IDENT, DEST)
    geste.deposer_coupe(env.c.run, IDENT)
    with pytest.raises(passage.ErreurDevicelab) as e:
        env.passer()
    assert e.value.raison == "coupe_proprietaire"
    assert ["devicelab_refus", IDENT, "coupe_proprietaire"] in env.audits()
    assert "c2-armer" not in _noms(env) and "creer" not in _noms(env)


def test_coupe_pendant_le_passage_desarme_et_ne_rearme_jamais(env, monkeypatch):
    from devicelab import geste
    ecrits = []
    vrai = passage.c2.ecrire_reglage

    def noter(run, reponse, **kw):
        ecrits.append(kw.get("relais"))
        return vrai(run, reponse, **kw)
    monkeypatch.setattr(passage.c2, "ecrire_reglage", noter)
    base = env.fabrique()

    def rejouer(*a):
        r = base(*a)
        geste.deposer_coupe(env.c.run, IDENT)
        fin = time.monotonic() + 5
        while ["c2-desarmer", IDENT, "proprietaire"] not in env.verbes() and time.monotonic() < fin:
            time.sleep(0.02)
        return r
    monkeypatch.setattr(passage.rejeu_reseau, "rejouer", rejouer)
    autorise.poser(env.c.run, IDENT, DEST)
    env.passer()
    v = env.verbes()
    i = v.index(["c2-desarmer", IDENT, "proprietaire"])
    assert "c2-armer" not in [x[0] for x in v[i:]]
    armes = [r for r in ecrits if r]
    assert len(armes) == 1  # l'armement initial seulement : aucune reconnexion relayée après la coupure
