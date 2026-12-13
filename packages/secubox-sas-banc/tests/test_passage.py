# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

# Tests de l'orchestrateur sbx-banc-passer (#4574, HG-06 tâche 4) : faux sudo (verbes du ctl, qemu simulé)
# dans un PATH temporaire, racine substituée ; aucun accès système réel.
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

PKG = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PKG))
from sas_banc import passage  # noqa: E402
from sas_banc.clone import Chemins, ErreurBanc  # noqa: E402

FAUX = Path(__file__).with_name("faux_banc.py")
ELF_ARM = b"\x7fELF\x01\x01\x01" + b"\x00" * 9 + b"\x02\x00" + (40).to_bytes(2, "little") + b"\x00" * 40
ORPHELIN = "banc-20261201000000-deadbeef"


@pytest.fixture
def banc(tmp_path, monkeypatch):
    bin_ = tmp_path / "bin"
    bin_.mkdir()
    for n in ("lxc-copy", "lxc-info", "lxc-attach", "lxc-start", "sudo"):
        (bin_ / n).symlink_to(FAUX)
    FAUX.chmod(0o755)
    racine = tmp_path / "racine"
    (racine / "run/secubox-sas-banc").mkdir(parents=True)
    (racine / "run/secubox-sas-banc/puits-pret").touch()
    (racine / "data/lxc/sas-banc-clones").mkdir(parents=True)
    faux = tmp_path / "faux"
    faux.mkdir()
    monkeypatch.setenv("PATH", f"{bin_}:{os.environ['PATH']}")
    monkeypatch.setenv("FAUX_DIR", str(faux))
    monkeypatch.setenv("FAUX_RACINE", str(racine))
    monkeypatch.setattr(passage, "ECHELLE", 0.02)
    from sas_banc import clone as clone_mod
    monkeypatch.setattr(clone_mod, "CONF", tmp_path / "sas-banc.toml")  # absent : compte « invite »
    ech = tmp_path / "echantillon"
    ech.write_bytes(ELF_ARM)

    class B:
        c = Chemins(racine)
        echantillon = ech

        @staticmethod
        def appels():
            f = faux / "appels.jsonl"
            return [json.loads(x) for x in f.read_text().splitlines()] if f.exists() else []

        @staticmethod
        def sudo():
            return [a["args"][2:] for a in B.appels() if a["cmd"] == "sudo"]

    return B


def test_arch_elf_connues():
    from sas_banc.arch import detecter_arch

    def elf(machine, classe, donnees):
        ordre = "little" if donnees == 1 else "big"
        return b"\x7fELF" + bytes([classe, donnees, 1]) + b"\x00" * 9 + b"\x02\x00" + machine.to_bytes(2, ordre)

    assert detecter_arch(elf(40, 1, 1)) == "arm"
    assert detecter_arch(elf(183, 2, 1)) == "aarch64"
    assert detecter_arch(elf(8, 1, 2)) == "mips"
    assert detecter_arch(elf(8, 1, 1)) == "mipsel"
    assert detecter_arch(elf(3, 1, 1)) == "i386"
    assert detecter_arch(elf(62, 2, 1)) == "x86_64"
    assert detecter_arch(b"#!/bin/sh\nwget x\n") == "sh"
    assert detecter_arch(elf(40, 1, 2)) is None  # ARM gros-boutiste : pas d'émulateur
    assert detecter_arch(elf(8, 2, 2)) is None  # mips64
    assert detecter_arch(elf(20, 1, 2)) is None  # PowerPC
    assert detecter_arch(b"MZ\x90\x00") is None and detecter_arch(b"") is None and detecter_arch(b"\x7fELF") is None


def test_arch_inconnue_refus_sans_clone(banc):
    banc.echantillon.write_bytes(b"MZ\x90\x00" + b"\x00" * 100)
    with pytest.raises(ErreurBanc) as e:
        passage.passer(banc.echantillon, 90, banc.c)
    assert e.value.raison == "arch_inconnue"
    assert not any(x[0] in ("creer", "executer") for x in banc.sudo())
    assert ["audit", "banc_refus", "-", "arch_inconnue"] in banc.sudo()


def test_duree_bornee_60_240(banc):
    for d in (59, 241, 0, -5, True, "90"):
        with pytest.raises(ValueError):
            passage.passer(banc.echantillon, d, banc.c)
    assert banc.appels() == []
    assert passage.verifier_duree(60) == 60 and passage.verifier_duree(240) == 240
    assert passage.main([str(banc.echantillon), "--duree", "30"]) == 2


def test_echeance_tue_le_clone_et_ecrit_rapport(banc, monkeypatch):
    monkeypatch.setenv("FAUX_QEMU", "boucle")
    dossier = passage.passer(banc.echantillon, 60, banc.c)
    r = json.loads((dossier / "rapport.json").read_text())
    assert r["echeance"] is True and r["code_sortie"] is None and r["erreur"] is None
    assert r["clone_detruit"] is True
    nom = "banc-" + r["id"]
    s = banc.sudo()
    assert ["tuer", nom, "invite"] in s  # kill -9 -1 sous l'uid de l'invité (construit par le ctl)
    assert s.index(["arreter", nom]) < s.index(["detruire", nom])
    assert ["capture-debut", r["id"], "vethab12cd"] in s and ["capture-fin", r["id"]] in s


def test_passage_nominal_invite_qemu_strace(banc):
    dossier = passage.passer(banc.echantillon, 90, banc.c)
    r = json.loads((dossier / "rapport.json").read_text())
    assert r["arch"] == "arm" and r["code_sortie"] == 0 and r["sha256"] == hashlib.sha256(ELF_ARM).hexdigest()
    assert r["agents_c2"] == [] and r["c2_reglage"]["adaptateurs"] is True  # #4661 : agrégat toujours présent
    nom = "banc-" + r["id"]
    s = banc.sudo()
    assert s.index(["deposer", nom]) < s.index(["executer", nom, "arm", "invite"]) < s.index(["tuer", nom, "invite"])
    # tmpfs relevé clone vivant ; couche haute relevée en root seulement clone ARRÊTÉ (revue #4574)
    assert s.index(["tuer", nom, "invite"]) < s.index(["relever", nom, "invite"]) < s.index(["arreter", nom]) < s.index(["couche-haute", nom])
    # capture close avant l'arrêt du clone (veth détruit avec lui), une seule fois
    assert s.index(["capture-fin", r["id"]]) < s.index(["arreter", nom]) and s.count(["capture-fin", r["id"]]) == 1
    assert "--immediate-mode" in (PKG / "sbin/secubox-sas-bancctl").read_text()
    # aucun outil LXC lancé par l'orchestrateur : tout passe par les verbes fixes du ctl root
    assert all(a["cmd"] == "sudo" for a in banc.appels())
    assert (dossier / "strace.txt").read_text().startswith("123 open")
    assert not banc.c.passage_courant.exists()
    dep = json.loads((dossier / "depart.json").read_text())
    assert dep["type"] == "echantillon" and dep["duree"] == 90 and "commandes" not in dep


def test_clone_orphelin_nettoye_au_demarrage(banc):
    (banc.c.clones / ORPHELIN).mkdir()
    (banc.c.clones / "autre-chose").mkdir()
    passage.passer(banc.echantillon, 90, banc.c)
    s = banc.sudo()
    assert ["detruire", ORPHELIN] in s and ["arreter", ORPHELIN] in s
    assert s.index(["detruire", ORPHELIN]) < s.index(["preuve"])
    assert not any(x[1:] == ["autre-chose"] for x in s)


def test_temporaires_puits_nettoyes(banc):
    ch = banc.c.passages / "20261201000000-deadbeef/charges"
    ch.mkdir(parents=True)
    for n in (".tmp-clair-123", ".tmp-zip-456", "abc.zip"):
        (ch / n).write_bytes(b"x")
    banc.c.passage_courant.write_text("20261201000000-deadbeef\n")
    banc.echantillon.write_bytes(b"MZ")  # arch refusée : le nettoyage (sous verrou) ne se fait pas
    with pytest.raises(ErreurBanc):
        passage.passer(banc.echantillon, 90, banc.c)
    assert (ch / ".tmp-clair-123").exists()  # arch refusée avant le verrou : rien touché
    banc.echantillon.write_bytes(ELF_ARM)
    passage.passer(banc.echantillon, 90, banc.c)
    assert sorted(p.name for p in ch.iterdir()) == ["abc.zip"]


def test_preuve_echouee_pas_de_passage(banc, monkeypatch):
    monkeypatch.setenv("FAUX_SUDO_ECHEC", "preuve")
    with pytest.raises(ErreurBanc) as e:
        passage.passer(banc.echantillon, 90, banc.c)
    assert e.value.raison == "preuve_isolement"
    assert not any(x[0] == "creer" for x in banc.sudo())
    assert ["audit", "banc_refus", "-", "preuve_isolement"] in banc.sudo()
    monkeypatch.delenv("FAUX_SUDO_ECHEC")
    banc.c.puits_pret.unlink()  # puits absent : refus sans même demander la preuve
    with pytest.raises(ErreurBanc):
        passage.passer(banc.echantillon, 90, banc.c)
    assert not any(x[0] == "creer" for x in banc.sudo())


def test_preuve_refaite_juste_avant_le_demarrage(banc, monkeypatch):
    dossier = passage.passer(banc.echantillon, 90, banc.c)
    s0 = banc.sudo()
    nom = "banc-" + dossier.name
    preuves = [i for i, x in enumerate(s0) if x == ["preuve"]]
    assert len(preuves) == 2 and preuves[1] < s0.index(["demarrer", nom])
    # table tombée entre la première preuve et le démarrage : clone jamais démarré, détruit, rapport en erreur
    monkeypatch.setenv("FAUX_PREUVE_ECHEC_N", "2")
    dossier = passage.passer(banc.echantillon, 90, banc.c)
    r = json.loads((dossier / "rapport.json").read_text())
    assert r["erreur"] == "preuve_isolement" and r["clone_detruit"] is True
    nom = "banc-" + r["id"]
    s = banc.sudo()
    assert ["demarrer", nom] not in s and ["detruire", nom] in s
    assert ["audit", "banc_refus", r["id"], "preuve_isolement"] in s


def test_diff_tmpfs_liste_fichiers_sha256(banc):
    dossier = passage.passer(banc.echantillon, 90, banc.c)
    f = {(x["zone"], x["chemin"]): x for x in json.loads((dossier / "rapport.json").read_text())["fichiers"]}
    assert f[("tmpfs", "/tmp/drop.bin")]["sha256"] == hashlib.sha256(b"charge-deposee").hexdigest()
    assert ("tmpfs", "/tmp/banc/x") not in f  # l'échantillon lui-même n'est pas un fichier produit
    assert f[("rootfs", "/etc/trace")]["sha256"] == hashlib.sha256(b"ecrit-par-le-clone").hexdigest()


def test_lxc_copy_e_jamais_utilise(banc):
    passage.passer(banc.echantillon, 90, banc.c)
    assert len([x for x in banc.sudo() if x[0] == "creer"]) == 1
    # le démarrage passe par l'unité vérifiée (ctl), jamais par lxc-start direct
    assert not any(x["cmd"].startswith("lxc-") for x in banc.appels())
    src = "\n".join(p.read_text() for p in (PKG / "sas_banc").glob("*.py"))
    assert '"-e"' not in src and "--ephemeral" not in src
    ctl = [x for x in (PKG / "sbin/secubox-sas-bancctl").read_text().splitlines() if not x.lstrip().startswith("#")]
    copie = [x for x in ctl if "lxc-copy " in x]
    assert len(copie) == 1 and "-s -B overlay" in copie[0] and " -e" not in copie[0] and "--ephemeral" not in copie[0]


def test_passage_efface_en_erreur(banc, monkeypatch):
    monkeypatch.setenv("FAUX_COPY_ECHEC", "1")
    dossier = passage.passer(banc.echantillon, 90, banc.c)
    r = json.loads((dossier / "rapport.json").read_text())
    assert r["erreur"] == "clone_echec"
    copie = [a for a in banc.appels() if a["cmd"] == "sudo" and a["args"][2] == "creer"][0]
    assert copie["passage"] == r["id"]  # écrit pendant le passage, lu par le puits
    assert not banc.c.passage_courant.exists()
    assert ["detruire", "banc-" + r["id"]] in banc.sudo()
    assert ["audit", "banc_passage", r["id"], "erreur_clone_echec"] in banc.sudo()


def test_un_seul_passage_a_la_fois(banc):
    import fcntl
    fd = os.open(banc.c.verrou, os.O_RDWR | os.O_CREAT)
    fcntl.flock(fd, fcntl.LOCK_EX)
    try:
        with pytest.raises(ErreurBanc) as e:
            passage.passer(banc.echantillon, 90, banc.c)
        assert e.value.raison == "passage_en_cours"
        assert banc.sudo() == []  # pas de nettoyage d'un passage vivant
    finally:
        os.close(fd)


def test_strace_borne(banc, monkeypatch):
    monkeypatch.setattr(passage, "MAX_STRACE", 1000)
    monkeypatch.setenv("FAUX_QEMU", "gros")
    dossier = passage.passer(banc.echantillon, 90, banc.c)
    r = json.loads((dossier / "rapport.json").read_text())
    assert (dossier / "strace.txt").stat().st_size == 1000
    assert r["strace"] == {"octets": 1000, "tronque": True}


# --- ctl root et garde de config -----------------------------------------------------------------------------------

CTL = PKG / "sbin" / "secubox-sas-bancctl"
VERIFIE = PKG / "sbin" / "secubox-sas-banc-verifie"
TABLE_OK = """table inet secubox_sas_banc {
	chain forward {
		type filter hook forward priority -200; policy drop;
		iifname "br-banc" counter drop
	}
}"""


def _ctl(tmp_path, *args, table=TABLE_OK, nft_rc=0):
    r = tmp_path / "essai"
    (r / "bin").mkdir(parents=True, exist_ok=True)
    (r / "run/secubox-sas-banc").mkdir(parents=True, exist_ok=True)
    (r / "table").write_text(table)
    (r / "bin/nft").write_text(f"#!/bin/sh\ncat '{r}/table'; exit {nft_rc}\n")
    (r / "bin/ip").write_text("#!/bin/sh\necho '    inet 10.101.0.1/24 scope global br-banc'\n")
    for n in ("nft", "ip"):
        (r / "bin" / n).chmod(0o755)
    env = dict(os.environ, SECUBOX_SAS_BANC_ESSAI=str(r))
    p = subprocess.run([str(CTL), *args], capture_output=True, text=True, env=env)
    audit = r / "var/log/secubox/audit.log"
    return p, (audit.read_text() if audit.exists() else ""), r


@pytest.mark.skipif(os.geteuid() == 0, reason="mode essai refusé sous root")
def test_preuve_banc_refuse_sans_table(tmp_path):
    p, audit, r = _ctl(tmp_path, "preuve", nft_rc=1, table="")
    assert p.returncode == 1 and "preuve_table_absente" in audit
    (r / "run/secubox-sas-banc/puits-pret").touch()
    p, _, _ = _ctl(tmp_path, "preuve")
    assert p.returncode == 0, p.stderr
    p, audit, _ = _ctl(tmp_path, "preuve", table=TABLE_OK.replace("}\n}", "\t\tmasquerade\n\t}\n}"))
    assert p.returncode == 1 and "preuve_masquerade_present" in audit
    p, audit, _ = _ctl(tmp_path, "preuve", table=TABLE_OK.replace("policy drop", "policy accept"))
    assert p.returncode == 1 and "preuve_forward_non_drop" in audit
    (r / "run/secubox-sas-banc/puits-pret").unlink()
    p, audit, _ = _ctl(tmp_path, "preuve")
    assert p.returncode == 1 and "preuve_puits_absent" in audit


@pytest.mark.skipif(os.geteuid() == 0, reason="mode essai refusé sous root")
def test_ctl_arguments_stricts(tmp_path):
    for args in (["demarrer", "x"], ["demarrer", "banc-../../x"], ["detruire", "banc-20261201000000-DEADBEEF"],
                 ["capture-debut", "20261201000000-deadbeef", "eth0"], ["audit", "autre", "-", "x"],
                 ["audit", "banc_refus", "-", "Raison Libre"], ["sh"], ["preuve", "en-trop"],
                 ["demarrer", "banc-20261201000000-deadbeef", "en-trop"]):
        p, _, _ = _ctl(tmp_path, *args)
        assert p.returncode == 2, args
    p, audit, _ = _ctl(tmp_path, "audit", "banc_passage", "20261201000000-deadbeef", "fini")
    assert p.returncode == 0 and '"event":"banc_passage"' in audit


def test_sudoers_verbes_fixes():
    s = (PKG / "debian" / "secubox-sas-banc.sudoers").read_text()
    lignes = [x for x in s.splitlines() if x.strip() and not x.startswith("#")]
    assert not any(" ALL=(root) NOPASSWD: ALL" in x or x.rstrip().endswith("bancctl") for x in lignes)
    assert "secubox-sas-bancctl preuve" in s and "bancctl demarrer banc-*" in s


def test_config_verifiee_copiee_puis_lancee(tmp_path):
    inc = "lxc.include = /usr/share/secubox-sas-banc/commun.conf"
    low = "/data/lxc/sas-banc-modele/rootfs"
    conf = tmp_path / "banc-20261201000000-deadbeef" / "config"
    conf.parent.mkdir()
    conf.write_text(f"{inc}\nlxc.uts.name = banc\nlxc.rootfs.path = overlay:{low}:/data/lxc/sas-banc-clones/c/delta0\n")
    copie = tmp_path / "verifie" / "banc-20261201000000-deadbeef.conf"
    audit = tmp_path / "audit.log"
    p = subprocess.run([str(VERIFIE), str(conf), "--copie", str(copie), "--audit", str(audit)], capture_output=True, text=True)
    assert p.returncode == 0, p.stderr
    avant = copie.read_text()
    assert avant == conf.read_text() and oct(copie.stat().st_mode & 0o777) == "0o644"
    # TOCTOU : la config du clone modifiée APRÈS vérification n'atteint pas lxc-start, qui lit la copie
    conf.write_text(conf.read_text() + "lxc.apparmor.profile = unconfined\n")
    assert copie.read_text() == avant
    unite = (PKG / "systemd" / "secubox-sas-banc@.service").read_text()
    assert "--copie /run/secubox-sas-banc-verifie/%i.conf" in unite
    assert "ExecStart=/usr/bin/lxc-start -F -P /data/lxc/sas-banc-clones -n %i -f /run/secubox-sas-banc-verifie/%i.conf" in unite
    # config refusée : aucune copie publiée, aucun temporaire laissé
    copie.unlink()
    p = subprocess.run([str(VERIFIE), str(conf), "--copie", str(copie), "--audit", str(audit)], capture_output=True, text=True)
    assert p.returncode == 1 and not copie.exists() and list(copie.parent.iterdir()) == []


# --- correctifs de revue (C1, I1, I2, I3) --------------------------------------------------------------------------

from sas_banc import detruire as dtr  # noqa: E402
from sas_banc.diff import couche_haute  # noqa: E402

NOM = "banc-20261208000000-0badcafe"


def _clones(tmp_path):
    c = tmp_path / "clones"
    c.mkdir()
    return c


def test_detruire_lien_a_la_place_du_clone_refuse(tmp_path):
    c = _clones(tmp_path)
    cible = tmp_path / "precieux"
    cible.mkdir()
    (cible / "f").write_text("garder")
    (c / NOM).symlink_to(cible)
    with pytest.raises(dtr.Refus):
        dtr.detruire(NOM, str(c), os.getuid())
    assert (cible / "f").read_text() == "garder"
    with pytest.raises(dtr.Refus):  # parent en lien : refus aussi
        (tmp_path / "lienparent").symlink_to(c)
        dtr.detruire(NOM, str(tmp_path / "lienparent"), os.getuid())


def test_detruire_lien_dans_le_clone_supprime_le_lien_pas_sa_cible(tmp_path):
    c = _clones(tmp_path)
    cible = tmp_path / "precieux"
    cible.mkdir()
    (cible / "f").write_text("garder")
    d = c / NOM / "delta0" / "etc"
    d.mkdir(parents=True)
    (d / "lien-rep").symlink_to(cible)
    (d / "lien-fic").symlink_to(cible / "f")
    (d / "x").write_text("y")
    assert dtr.detruire(NOM, str(c), os.getuid()) is True
    assert not (c / NOM).exists() and (cible / "f").read_text() == "garder"
    assert dtr.detruire(NOM, str(c), os.getuid()) is False


def test_detruire_config_piegee_sans_effet(tmp_path):
    c = _clones(tmp_path)
    victime = tmp_path / "victime"
    victime.mkdir()
    (victime / "f").write_text("garder")
    marque = tmp_path / "marque"
    crochet = tmp_path / "crochet.sh"
    crochet.write_text(f"#!/bin/sh\ntouch {marque}\n")
    crochet.chmod(0o755)
    (c / NOM).mkdir()
    (c / NOM / "config").write_text(f"lxc.hook.destroy = {crochet}\nlxc.rootfs.path = dir:{victime}\n")
    assert dtr.detruire(NOM, str(c), os.getuid())
    assert not marque.exists() and (victime / "f").read_text() == "garder"
    # le ctl root n'appelle aucun outil LXC pour détruire
    code = [x for x in (PKG / "sbin/secubox-sas-bancctl").read_text().splitlines() if not x.lstrip().startswith("#")]
    assert not any("lxc-destroy" in x for x in code)
    assert any("secubox-sas-banc-detruire" in x for x in code)


def test_detruire_proprietaire_inattendu_ou_nom_invalide(tmp_path):
    c = _clones(tmp_path)
    (c / NOM).mkdir()
    with pytest.raises(dtr.Refus):
        dtr.detruire(NOM, str(c), os.getuid() + 1)
    assert (c / NOM).exists()
    for n in ("../x", "banc-x", "banc-20261208000000-0badcafe/.."):
        with pytest.raises(dtr.Refus):
            dtr.detruire(n, str(c), os.getuid())


def test_verifie_lien_refuse_sans_contenu(tmp_path):
    secret = tmp_path / "shadow"
    secret.write_text("root:SECRET-XYZ:1:0\n")
    conf = tmp_path / "clone1" / "config"
    conf.parent.mkdir()
    conf.symlink_to(secret)
    audit = tmp_path / "audit.log"
    p = subprocess.run([str(VERIFIE), str(conf), "--audit", str(audit)], capture_output=True, text=True)
    assert p.returncode == 1 and "SECRET" not in audit.read_text() + p.stderr
    conf.unlink()
    inc = "lxc.include = /usr/share/secubox-sas-banc/commun.conf"
    for ligne, attendu in (("lxc.hook.pre-start = /SECRET-XYZ", "ligne 2 : cle non autorisee ou valeur invalide : lxc.hook.pre-start"),
                           ("SECRET-XYZ:$1$abc", "ligne 2 : cle illisible")):
        conf.write_text(f"{inc}\n{ligne}\n")
        audit.unlink(missing_ok=True)
        p = subprocess.run([str(VERIFIE), str(conf), "--audit", str(audit)], capture_output=True, text=True)
        a = audit.read_text()
        assert p.returncode == 1 and attendu in a and "SECRET" not in a + p.stderr
    conf.write_text(inc + "\n" + "#" * 20000 + "\n")  # > 16 Kio
    p = subprocess.run([str(VERIFIE), str(conf), "--audit", str(audit)], capture_output=True, text=True)
    assert p.returncode == 1


def test_couche_haute_bornee(tmp_path):
    d = tmp_path / "delta0"
    (d / "a").mkdir(parents=True)
    for i in range(20):
        (d / "a" / f"f{i}").write_bytes(b"x" * 100)
    res, t = couche_haute(d, max_entrees=10)
    assert t == "entrees"
    res, t = couche_haute(d, max_octets=550)
    assert t == "octets" and sum(1 for x in res if x.get("sha256")) == 5
    res, t = couche_haute(d, delai=-1)
    assert t == "delai"
    res, t = couche_haute(d)
    assert t is None and len(res) == 20


def test_rapport_signale_troncature(banc, monkeypatch):
    monkeypatch.setenv("FAUX_MAX_ENTREES", "1")
    r = json.loads((passage.passer(banc.echantillon, 90, banc.c) / "rapport.json").read_text())
    assert r["couche_haute_tronquee"] == "entrees"


def test_prep_retire_repertoires_ouverts_a_tous(tmp_path):
    vt = tmp_path / "data/lxc/sas-banc-modele/rootfs/var/tmp"
    vt.mkdir(parents=True)
    vt.chmod(0o1777)
    p = subprocess.run([str(PKG / "sbin/secubox-sas-banc-prep"), "--essai", str(tmp_path)], capture_output=True, text=True)
    assert p.returncode == 0, p.stderr
    assert not vt.stat().st_mode & 0o022


def test_unite_runtime_max_et_captures_orphelines(banc):
    unite = (PKG / "systemd" / "secubox-sas-banc@.service").read_text()
    assert "RuntimeMaxSec=22800" in unite and "sbx-banc-borne-%i.timer" in unite  # 0.35.1 : borne par minuterie
    passage.passer(banc.echantillon, 90, banc.c)
    s = banc.sudo()
    assert s.index(["captures-orphelines"]) < s.index(["preuve"])
    assert "bancctl captures-orphelines" in (PKG / "debian/secubox-sas-banc.sudoers").read_text()


@pytest.mark.skipif(os.geteuid() == 0, reason="mode essai refusé sous root")
def test_ctl_captures_orphelines_ciblees(tmp_path):
    _, _, r = _ctl(tmp_path, "audit", "banc_passage", "-", "fini")
    etat = r / "run/secubox-sas-bancctl"
    etat.mkdir(parents=True)
    bon, autre = "20261208000000-0badcafe", "20261208000001-0badcafe"
    procs = {}
    for ident, chemin in ((bon, f"{r}/var/lib/secubox-sas-banc/passages/{bon}/flux.pcap"), (autre, "/ailleurs.pcap")):
        pr = subprocess.Popen(["sleep", "30"])
        procs[ident] = pr
        (etat / f"{ident}.pid").write_text(f"{pr.pid}\n")
        pd = r / "proc" / str(pr.pid)
        pd.mkdir(parents=True)
        (pd / "comm").write_text("tcpdump\n")
        (pd / "cmdline").write_bytes(b"\0".join([b"tcpdump", b"-w", chemin.encode()]) + b"\0")
    p, _, _ = _ctl(tmp_path, "captures-orphelines")
    assert p.returncode == 0, p.stderr
    try:
        assert procs[bon].wait(timeout=5) == -15
        assert procs[autre].poll() is None  # pid noté mais pas une capture de ce passage : épargné
        assert not list(etat.iterdir())
    finally:
        for pr in procs.values():
            pr.kill()
            pr.wait()


def test_demons_vivent_jusqu_a_l_echeance(tmp_path, monkeypatch):
    """Le parent du bot sort à l'instant : le clone reste vivant jusqu'à l'échéance, puis tout est tué (#4574)."""
    import subprocess
    import time
    monkeypatch.setattr(passage, "ECHELLE", 0.02)
    ordre = []

    class FauxClone:
        def executer(self, arch, compte="invite", **kw):
            ordre.append(("executer", time.monotonic()))
            return subprocess.Popen(["true"], **kw)

        def tuer(self, compte="invite", **kw):
            ordre.append(("tuer", time.monotonic()))
            return subprocess.Popen(["true"], **kw)

    r = passage._executer(FauxClone(), "arm", 50, tmp_path)
    assert [o for o, _ in ordre] == ["executer", "tuer"]
    assert ordre[1][1] - ordre[0][1] >= 50 * 0.02 * 0.9
    assert r["echeance"] is False and r["code_sortie"] == 0


def test_echeance_sudo_root_non_signalable(banc, monkeypatch):
    """À l'échéance, terminate() sur le sudo root lève PermissionError : le passage finit sans erreur interne (#4574)."""
    import subprocess as sp
    monkeypatch.setenv("FAUX_QEMU", "boucle")

    def refuse(self):
        raise PermissionError(1, "Operation not permitted")
    monkeypatch.setattr(sp.Popen, "terminate", refuse)
    monkeypatch.setattr(sp.Popen, "kill", refuse)
    dossier = passage.passer(banc.echantillon, 60, banc.c)
    r = json.loads((dossier / "rapport.json").read_text())
    assert r["echeance"] is True and r["erreur"] is None and r["clone_detruit"] is True
