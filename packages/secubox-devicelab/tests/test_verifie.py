# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""ctl root, vérificateur de config LXC, modèle LXC et sudoers de DeviceLab (ref #4637)."""
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

PKG = Path(__file__).resolve().parents[1]
VERIFIE = PKG / "sbin" / "secubox-devicelab-verifie"
CTL = PKG / "sbin" / "secubox-devicelabctl"
IMAGE = PKG / "sbin" / "secubox-devicelab-image"
NOM = "devlab-20261210000000-deadbeef"
ID = "20261210000000-deadbeef"
INC = "lxc.include = /usr/share/secubox-devicelab/commun.conf"
LOWER = "/data/devicelab/images/camera-arm-openipc/1/rootfs"
CLONES = "/data/lxc/devicelab-clones"
sous_root = pytest.mark.skipif(os.geteuid() == 0, reason="mode essai refusé sous root")


def _config(tmp_path, *lignes, nom=NOM):
    cfg = tmp_path / nom / "config"
    cfg.parent.mkdir(parents=True, exist_ok=True)
    cfg.write_text("\n".join(lignes) + "\n")
    return cfg


def _verifie(cfg, *extra, audit=None):
    a = ["--audit", str(audit)] if audit else ["--audit", str(cfg.parent.parent / "audit.log")]
    return subprocess.run([str(VERIFIE), str(cfg), *a, *extra], capture_output=True, text=True)


BASE = [INC, f"lxc.uts.name = {NOM}", f"lxc.rootfs.path = overlay:{LOWER}:{CLONES}/{NOM}/overlay/delta",
        "lxc.net.0.hwaddr = 02:5a:54:00:00:01"]


# --- vérificateur -------------------------------------------------------------------------------------------------

def test_verifie_refuse_cle_non_autorisee(tmp_path):
    cfg = _config(tmp_path, INC, "lxc.cap.keep = sys_admin")
    r = _verifie(cfg)
    assert r.returncode == 1
    ev = json.loads((tmp_path / "audit.log").read_text().splitlines()[-1])
    assert ev["module"] == "devicelab" and ev["event"] == "devicelab_refus" and ev["clone"] == NOM
    assert "sys_admin" not in json.dumps(ev)  # le contenu refusé n'est jamais recopié


def test_verifie_accepte_overlay_dimage(tmp_path):
    cfg = _config(tmp_path, "# commentaire", "", *BASE)
    r = _verifie(cfg)
    assert r.returncode == 0, r.stderr
    assert not (tmp_path / "audit.log").exists()


def test_verifie_accepte_le_modele_lxc(tmp_path):
    t = (PKG / "lxc" / "modele.conf.in").read_text()
    t = t.replace("@MODELE@", "camera-arm-openipc").replace("@IMAGE@", LOWER)
    assert "@" not in "\n".join(ligne for ligne in t.splitlines() if not ligne.startswith("#"))
    cfg = _config(tmp_path, *t.splitlines(), nom="devicelab-modele-camera-arm-openipc")
    r = _verifie(cfg)
    assert r.returncode == 0, r.stderr


def test_verifie_refuse_toute_autre_cle(tmp_path):
    for extra in ("lxc.net.0.type = none", "lxc.seccomp.profile =", "lxc.cgroup2.memory.max = max",
                  "lxc.mount.entry = /etc etc none bind 0 0", "lxc.net.1.type = phys", "lxc.idmap = u 0 0 1",
                  "lxc.include = /tmp/autre.conf", "lxc.apparmor.profile = unconfined", "lxc.init.cmd = /bin/sh",
                  "lxc.include = /usr/share/secubox-sas-banc/commun.conf"):
        assert _verifie(_config(tmp_path, *BASE, extra)).returncode == 1, extra


def test_verifie_refuse_include_absent_double_et_rootfs_hors_images(tmp_path):
    assert _verifie(_config(tmp_path, *BASE[1:])).returncode == 1
    assert _verifie(_config(tmp_path, *BASE, INC)).returncode == 1
    autre = "devlab-20261210000000-cafebabe"
    for rootfs in ("dir:/", "dir:/data/lxc/autre/rootfs", "dir:/data/devicelab/images/../../etc",
                   "dir:/data/devicelab/images/x/../y/rootfs", "dir:/data/devicelab/images/x/1/autre",
                   "dir:/data/devicelab/images/x/.hidden/rootfs", "dir:/data/devicelab/imagesX/x/1/rootfs",
                   f"overlay:/:{CLONES}/{NOM}/overlay/delta",
                   f"overlay:/data/lxc/sas-banc-modele/rootfs:{CLONES}/{NOM}/overlay/delta",
                   f"overlay:{LOWER}:{CLONES}/../x",
                   f"overlay:{LOWER}:{CLONES}/{autre}/overlay/delta",  # couche haute d'un AUTRE clone
                   f"overlay:{LOWER}:{CLONES}/{NOM}/overlay/delta:/x",
                   f"overlay:{LOWER}:/tmp/{NOM}/overlay/delta"):
        r = _verifie(_config(tmp_path, INC, f"lxc.uts.name = {NOM}", f"lxc.rootfs.path = {rootfs}"))
        assert r.returncode == 1, rootfs


def test_verifie_refuse_repertoire_du_clone_en_lien(tmp_path):
    ailleurs = tmp_path / "ailleurs"
    ailleurs.mkdir()
    (ailleurs / "config").write_text("\n".join(BASE) + "\n")
    (tmp_path / NOM).symlink_to(ailleurs)
    r = _verifie(tmp_path / NOM / "config")
    assert r.returncode == 1 and "lien" in (tmp_path / "audit.log").read_text()


def test_verifie_copie_toctou(tmp_path):
    cfg = _config(tmp_path, *BASE)
    copie = tmp_path / "verifie" / f"{NOM}.conf"
    assert _verifie(cfg, "--copie", str(copie)).returncode == 0
    avant = copie.read_text()
    assert avant == cfg.read_text() and copie.stat().st_mode & 0o777 == 0o644
    cfg.write_text(cfg.read_text() + "lxc.apparmor.profile = unconfined\n")
    copie.unlink()
    assert _verifie(cfg, "--copie", str(copie)).returncode == 1
    assert list(copie.parent.iterdir()) == []


def test_verifie_python_isole():
    assert VERIFIE.read_text().splitlines()[0] == "#!/usr/bin/python3 -I"


# --- config LXC commune ---------------------------------------------------------------------------------------------

def test_commun_conf_isolement():
    c = (PKG / "lxc" / "commun.conf").read_text()
    actif = [ligne for ligne in c.splitlines() if ligne and not ligne.startswith("#")]
    assert "lxc.idmap = u 0 1327000 2000" in actif and "lxc.idmap = g 0 1327000 2000" in actif
    assert not any("1325000" in ligne or "1323000" in ligne or " 0 100000 " in ligne for ligne in actif)  # banc, sas telnet, conteneurs
    for cle in ("lxc.net.0.link = br-devlab", "lxc.net.0.ipv4.address = 10.102.0.2/24",
                "lxc.net.0.ipv4.gateway = 10.102.0.1", "lxc.apparmor.raw = deny network inet6,",
                "lxc.apparmor.raw = deny network raw,", "lxc.apparmor.raw = deny network packet,",
                "lxc.cgroup2.memory.max = 256M", "lxc.cgroup2.memory.swap.max = 0", "lxc.cgroup2.pids.max = 128",
                "lxc.cgroup2.cpu.max = 100000 100000", "lxc.cap.keep = net_bind_service", "lxc.no_new_privs = 1",
                "lxc.seccomp.profile = /usr/share/secubox-sas-banc/seccomp", "lxc.apparmor.allow_nesting = 0"):
        assert cle in actif, cle
    assert not any("br-banc" in ligne or "10.101." in ligne for ligne in actif)
    assert sum(ligne.startswith("lxc.net.") and ".type" in ligne for ligne in actif) == 1  # un seul veth


# --- ctl root -------------------------------------------------------------------------------------------------------

TABLE_OK = """table inet secubox_devicelab {
	chain forward {
		type filter hook forward priority -200; policy drop;
		oifname "br-devlab" ip daddr != 10.102.0.0/24 counter drop
	}
}"""


def _essai(tmp_path):
    r = tmp_path / "essai"
    for d in ("bin", "run/secubox-devicelab", "data/lxc/devicelab-clones"):
        (r / d).mkdir(parents=True, exist_ok=True)
    return r


def _faux(r, nom, corps):
    p = r / "bin" / nom
    p.write_text("#!/bin/sh\n" + corps + "\n")
    p.chmod(0o755)


def _ctl(r, *args):
    # R10 : PATH passé explicitement ; le ctl fige le sien et ne garde que $R/bin devant.
    env = {"SECUBOX_DEVICELAB_ESSAI": str(r), "PATH": "/usr/bin:/bin"}
    p = subprocess.run([str(CTL), *args], capture_output=True, text=True, env=env)
    a = r / "var/log/secubox/audit.log"
    return p, [json.loads(x) for x in a.read_text().splitlines()] if a.exists() else []


def test_ctl_refuse_nom_hors_motif(tmp_path):
    r = subprocess.run([str(CTL), "creer", "pas-un-nom", "camera-arm-openipc"],
                       env={"SECUBOX_DEVICELAB_ESSAI": str(tmp_path), "PATH": "/usr/bin:/bin"}, capture_output=True)
    assert r.returncode == 2


@sous_root
def test_ctl_arguments_stricts(tmp_path):
    r = _essai(tmp_path)
    for args in (["demarrer", "x"], ["demarrer", "devlab-../../x"], ["detruire", "devlab-20261210000000-DEADBEEF"],
                 ["creer", NOM], ["creer", NOM, "../x"], ["creer", NOM, "Camera"], ["creer", NOM, "-x"],
                 ["creer", "banc-20261210000000-deadbeef", "camera-arm-openipc"],
                 ["capture-debut", ID, "eth0"], ["capture-debut", "x", "veth1"], ["capture-fin", "x"],
                 ["audit", "autre", "-", "x"], ["audit", "devicelab_refus", "-", "Raison Libre"],
                 ["audit", "banc_refus", "-", "x"], ["sh"], [], ["preuve", "en-trop"], ["tracer", NOM, "1"],
                 ["redemarrer", NOM, "en-trop"], ["relais-appliquer"], ["deposer", NOM], ["executer", NOM, "arm"]):
        p, _ = _ctl(r, *args)
        assert p.returncode == 2, args


@sous_root
def test_ctl_essai_refuse_sous_root_et_path_fige():
    t = CTL.read_text()
    assert 'PATH=/usr/sbin:/usr/bin:/sbin:/bin' in t and "mode essai refusé sous root" in t
    assert "umask 022" in t


@sous_root
def test_ctl_audit_json(tmp_path):
    r = _essai(tmp_path)
    p, ev = _ctl(r, "audit", "devicelab_passage", ID, "fini")
    assert p.returncode == 0, p.stderr
    assert ev[-1]["module"] == "devicelab" and ev[-1]["event"] == "devicelab_passage"
    assert ev[-1]["passage"] == ID and ev[-1]["raison"] == "fini"


@sous_root
def test_ctl_preuve(tmp_path):
    r = _essai(tmp_path)
    (r / "table").write_text(TABLE_OK)
    _faux(r, "nft", f"cat '{r}/table'")
    _faux(r, "ip", "echo '    inet 10.102.0.1/24 scope global br-devlab'")
    p, ev = _ctl(r, "preuve")
    assert p.returncode == 1 and ev[-1]["raison"] == "preuve_puits_absent"
    (r / "run/secubox-devicelab/puits-pret").touch()
    p, _ = _ctl(r, "preuve")
    assert p.returncode == 0, p.stderr
    (r / "table").write_text(TABLE_OK.replace("counter drop", "masquerade"))
    p, ev = _ctl(r, "preuve")
    assert p.returncode == 1 and ev[-1]["raison"] == "preuve_masquerade_present"
    (r / "table").write_text(TABLE_OK.replace("policy drop", "policy accept"))
    p, ev = _ctl(r, "preuve")
    assert p.returncode == 1 and ev[-1]["raison"] == "preuve_forward_non_drop"
    (r / "table").write_text(TABLE_OK)
    _faux(r, "ip", "echo '    inet 10.101.0.1/24 scope global br-banc'")
    p, ev = _ctl(r, "preuve")
    assert p.returncode == 1 and ev[-1]["raison"] == "preuve_pont_absent"
    _faux(r, "nft", "exit 1")
    p, ev = _ctl(r, "preuve")
    assert p.returncode == 1 and ev[-1]["raison"] == "preuve_table_absente"


def _modele_lxc(r, image):
    # LXC (storage_copy) exige que le chemin du rootfs d'origine contienne le nom du conteneur copié : le modèle
    # porte donc le nom du modèle, dans son propre lxcpath (constat gk6, T12).
    m = r / "data/lxc/devicelab-modeles/camera-arm-openipc"
    m.mkdir(parents=True, exist_ok=True)
    t = (PKG / "lxc" / "modele.conf.in").read_text()
    (m / "config").write_text(t.replace("@MODELE@", "camera-arm-openipc").replace("@IMAGE@", image))
    # faux lxc-copy : note ses arguments et pose la config qu'écrirait LXC
    _faux(r, "lxc-copy", f"""echo "$@" > '{r}/lxc-copy.args'
mkdir -p '{r}/data/lxc/devicelab-clones/{NOM}/overlay/delta'
cat > '{r}/data/lxc/devicelab-clones/{NOM}/config' <<FIN
{INC}
lxc.uts.name = {NOM}
lxc.rootfs.path = overlay:{image}:{CLONES}/{NOM}/overlay/delta
FIN""")
    return m


@sous_root
def test_ctl_creer_clone_overlay_et_audit(tmp_path):
    r = _essai(tmp_path)
    (r / LOWER.lstrip("/")).mkdir(parents=True)
    _modele_lxc(r, LOWER)
    p, ev = _ctl(r, "creer", NOM, "camera-arm-openipc")
    assert p.returncode == 0, p.stderr
    args = (r / "lxc-copy.args").read_text().split()
    assert args == ["-P", f"{r}/data/lxc/devicelab-modeles", "-n", "camera-arm-openipc", "-p",
                    f"{r}/data/lxc/devicelab-clones", "-N", NOM, "-s", "-B", "overlay"]
    assert "-e" not in args
    assert ev[-1]["event"] == "devicelab_creation" and ev[-1]["passage"] == ID
    assert (r / "data/lxc/devicelab-clones" / NOM).stat().st_mode & 0o777 == 0o755
    # deuxième création : refus (déjà présent)
    p, _ = _ctl(r, "creer", NOM, "camera-arm-openipc")
    assert p.returncode == 1


@sous_root
def test_ctl_creer_refuse_image_remplacee_par_un_lien(tmp_path):
    # Un modèle validé au chargement peut être échangé ensuite par un lien : le ctl résout le chemin à l'exécution.
    r = _essai(tmp_path)
    vraie = r / "etc"
    vraie.mkdir()
    (r / LOWER.lstrip("/")).parent.mkdir(parents=True)
    (r / LOWER.lstrip("/")).symlink_to(vraie)
    _modele_lxc(r, LOWER)
    p, ev = _ctl(r, "creer", NOM, "camera-arm-openipc")
    assert p.returncode == 1
    assert not (r / "lxc-copy.args").exists()
    assert ev[-1]["event"] == "devicelab_refus" and ev[-1]["raison"] == "image_hors_racine"
    # lien interne à la racine des images : refusé aussi (le chemin résolu doit être le chemin déclaré)
    (r / LOWER.lstrip("/")).unlink()
    autre = r / "data/devicelab/images/camera-arm-openipc/2/rootfs"
    autre.mkdir(parents=True)
    (r / LOWER.lstrip("/")).symlink_to(autre)
    p, _ = _ctl(r, "creer", NOM, "camera-arm-openipc")
    assert p.returncode == 1 and not (r / "lxc-copy.args").exists()


@sous_root
def test_ctl_creer_refuse_modele_absent_ou_config_non_conforme(tmp_path):
    r = _essai(tmp_path)
    p, _ = _ctl(r, "creer", NOM, "camera-arm-openipc")
    assert p.returncode == 1
    (r / LOWER.lstrip("/")).mkdir(parents=True)
    m = _modele_lxc(r, LOWER)
    with (m / "config").open("a") as f:
        f.write("lxc.apparmor.profile = unconfined\n")
    p, _ = _ctl(r, "creer", NOM, "camera-arm-openipc")
    assert p.returncode == 1 and not (r / "lxc-copy.args").exists()


@sous_root
def test_ctl_creer_refuse_image_hors_du_dossier_du_modele(tmp_path):
    """L'image doit être sous /data/devicelab/images/<modele>/ : sinon lxc-copy échouerait (nom absent du chemin)."""
    r = _essai(tmp_path)
    autre = "/data/devicelab/images/autre-modele/1/rootfs"
    (r / autre.lstrip("/")).mkdir(parents=True)
    _modele_lxc(r, autre)
    p, ev = _ctl(r, "creer", NOM, "camera-arm-openipc")
    assert p.returncode == 1 and not (r / "lxc-copy.args").exists()
    assert ev[-1]["event"] == "devicelab_refus" and ev[-1]["raison"] == "image_hors_modele"


def test_ctl_unites_et_verbes():
    t = CTL.read_text()
    actif = "\n".join(ligne for ligne in t.splitlines() if not ligne.lstrip().startswith("#"))
    assert 'secubox-devicelab@$1.service' in actif
    assert "lxc-destroy" not in actif and "secubox-sas-banc@" not in actif
    assert "-s -B overlay" in actif
    assert "strace" in actif and "-o /dev/stderr" in actif
    for v in ("preuve)", "creer)", "etat)", "veth)", "tracer)", "relever)", "couche-haute)", "capture-debut)",
              "capture-fin)", "redemarrer)", "detruire)", "audit)"):
        assert v in actif, v
    assert "extraire" not in actif  # l'extraction d'image n'est jamais un verbe du ctl


# --- sudoers --------------------------------------------------------------------------------------------------------

def test_sudoers_verbes_fixes():
    s = (PKG / "debian" / "secubox-devicelab.sudoers").read_text()
    lignes = [x for x in s.splitlines() if x.strip() and not x.startswith("#")]
    assert not any("NOPASSWD: ALL" in x or x.rstrip().endswith("devicelabctl") or x.rstrip().endswith("devicelabctl,")
                   for x in lignes)
    assert "secubox-devicelab-image" not in "\n".join(lignes)  # geste hors ligne, jamais par sudo
    assert "secubox-devicelabctl preuve" in s and "devicelabctl creer devlab-* *" in s
    cmds = re.findall(r"/usr/sbin/(\S+)", "\n".join(lignes))
    assert set(cmds) == {"secubox-devicelabctl"}
    # Lot 2 (#4650) : verbes c2 aux motifs serrés (le ctl revalide tout).
    assert "/usr/sbin/secubox-devicelabctl compteurs," in s
    assert "devicelabctl c2-armer [0-9]*-[0-9a-f]* [1-9]*.*.*.*\\:[1-9]* relais," in s
    assert "devicelabctl c2-armer [0-9]*-[0-9a-f]* [1-9]*.*.*.*\\:[1-9]* canal," in s
    assert "devicelabctl c2-desarmer [0-9]*-[0-9a-f]* [a-z_]*" in s
    assert "devicelabctl c2-emuler [0-9]*-[0-9a-f]* [a-z0-9_]* [0-9a-f]*," in s
    assert "devicelabctl c2-emule-retirer [0-9]*-[0-9a-f]*, \\\n" in s
    # #4666 : détonation — SHA strict, nom de charge, ID de passage ; gk6 revérifié par le ctl (banc_ok)
    assert "devicelabctl detonation-poser [0-9]*-[0-9a-f]* [0-9a-f]* [A-Za-z0-9]*\n" in s
    assert "scenario-retirer" not in s  # appelé par le seul consommateur root, jamais par sudo
    assert "/usr/sbin/secubox-devicelabctl c2-purger [a-z_]*" in s and "c2-purger *" not in s
    # M1 : aucun événement devicelab_c2_* par `audit` via sudo (seul le ctl les écrit) : pas de « désarmé » forgé.
    assert "audit devicelab_c2" not in s
    assert "audit devicelab_c2_*" not in s and "c2-armer *" not in s
    assert "Defaults!SBX_DEVICELAB_CTL env_reset, !setenv" in s
    assert "secubox-devicelab ALL=(root) NOPASSWD: SBX_DEVICELAB_CTL" in s


@pytest.mark.skipif(shutil.which("visudo") is None, reason="visudo absent")
def test_sudoers_syntaxe():
    r = subprocess.run(["visudo", "-cf", str(PKG / "debian" / "secubox-devicelab.sudoers")],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr


@pytest.mark.parametrize("script", ["secubox-devicelabctl", "secubox-devicelab-image"])
def test_shell_propre(script):
    f = PKG / "sbin" / script
    assert subprocess.run(["sh", "-n", str(f)]).returncode == 0
    if shutil.which("shellcheck"):
        r = subprocess.run(["shellcheck", "-s", "sh", str(f)], capture_output=True, text=True)
        assert r.returncode == 0, r.stdout


# --- valeurs sur plusieurs lignes (revue Tâche 4, fix 1) ------------------------------------------------------------

@sous_root
def test_ctl_refuse_toute_valeur_multiligne(tmp_path):
    # grep -x valide ligne par ligne : une 2e ligne ne doit jamais passer, quel que soit le verbe.
    r = _essai(tmp_path)
    mauvais_nom = f"{NOM}\ndevlab-../../x"
    for fin in ("\n", "\r"):
        for args in (["creer", mauvais_nom, "camera-arm-openipc"], ["creer", NOM, "camera-arm-openipc\n../x"],
                     ["creer", NOM + fin, "camera-arm-openipc"],
                     *[[v, mauvais_nom] for v in ("demarrer", "arreter", "redemarrer", "etat", "veth", "tracer",
                                                  "relever", "couche-haute", "detruire")],
                     ["capture-debut", ID + fin + "x", "veth1"], ["capture-debut", ID, "veth1" + fin + "eth0"],
                     ["capture-fin", ID + fin + "x"],
                     ["audit", "devicelab_passage", ID + fin + "x", "fini"],
                     ["audit", "devicelab_passage", ID, "fini" + fin + "x"]):
            p, _ = _ctl(r, *args)
            assert p.returncode == 2, args


@sous_root
def test_ctl_audit_non_forgeable(tmp_path):
    r = _essai(tmp_path)
    faux = 'x"}\n{"ts":"2026","module":"devicelab","event":"devicelab_passage","passage":"-","raison":"faux'
    for args in (["audit", "devicelab_passage", ID, "fini\n" + faux], ["audit", "devicelab_passage", ID + "\n" + faux, "x"]):
        p, ev = _ctl(r, *args)
        assert p.returncode == 2 and ev == []
    assert not (r / "var/log/secubox/audit.log").exists()


def test_conf_reseau_devicelab():
    t = (PKG / "conf" / "devicelab.toml").read_text()
    assert 'pont = "br-devlab"' in t and 'adresse = "10.102.0.1/24"' in t
    assert "br-banc" not in t and "10.66." not in t


@sous_root
def test_ctl_detruire_passe_par_l_outil(tmp_path):
    """T12 : une seule destruction — le verbe detruire du ctl appelle secubox-devicelab-detruire (aucun doublon)."""
    r = _essai(tmp_path)
    _faux(r, "systemctl", 'case "$1" in is-active) exit 3 ;; *) exit 0 ;; esac')
    (r / "usr/lib/secubox").mkdir(parents=True)
    (r / "usr/lib/secubox/sas-banc").symlink_to(PKG.parent / "secubox-sas-banc")
    (r / "data/lxc/devicelab-clones" / NOM / "overlay/delta").mkdir(parents=True)
    p, ev = _ctl(r, "detruire", NOM)
    assert p.returncode == 0, p.stderr
    assert not (r / "data/lxc/devicelab-clones" / NOM).exists()
    assert ev[-1]["event"] == "devicelab_destruction"
    actif = "\n".join(x for x in CTL.read_text().splitlines() if not x.lstrip().startswith("#"))
    assert "secubox-devicelab-detruire" in actif and "from sas_banc import detruire" not in actif


def test_commun_conf_console_pour_init_busybox():
    """0.1.3 : le micrologiciel (init BusyBox) exige /dev/console et /dev/pts ; console allouée par LXC (bind-mount,
    jamais mknod dans la victime non privilégiée), devpts actif. L'isolement ne change pas (idmap, réseau, caps)."""
    c = (PKG / "lxc" / "commun.conf").read_text()
    actif = [x.strip() for x in c.splitlines() if x.strip() and not x.lstrip().startswith("#")]
    assert "lxc.console.path = none" not in actif  # une console est allouée
    assert "lxc.autodev = 1" in actif
    pty = [x for x in actif if x.startswith("lxc.pty.max")]
    assert pty and int(pty[0].split("=")[1]) >= 1  # devpts : /dev/pts et le pty de la console
    # Aucune capacité rendue, pas de privilège : la console ne rouvre pas la victime.
    assert "lxc.cap.keep = net_bind_service" in actif and "lxc.idmap = u 0 1327000 2000" in actif
