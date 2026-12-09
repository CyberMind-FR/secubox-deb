# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""0.9.0 (#4574) : compte d'exécution « racine » (root du clone) sur option, persistance et contenus texte gardés
chiffrés, traces par charge exécutée (qemu -E QEMU_STRACE des charges étrangères), isolement réseau inchangé."""
import hashlib
import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

PKG = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PKG))
sys.path.insert(0, str(PKG.parents[1] / "common"))
from sas_banc import clone as clone_mod, passage, rapport, traces, zipae  # noqa: E402
from sas_banc.clone import ErreurBanc  # noqa: E402
from sas_banc.diff import couche_haute, est_texte, tmpfs_depuis_tar  # noqa: E402
from test_passage import banc  # noqa: E402,F401 — fixture partagée (faux sudo)

CTL = PKG / "sbin" / "secubox-sas-bancctl"
NOM = "banc-20261209120000-0123abcd"


# --- 1. configuration -------------------------------------------------------------------------------------------

def test_lire_compte_defaut_invite(tmp_path):
    f = tmp_path / "sas-banc.toml"
    assert clone_mod.lire_compte(f) == "invite"                       # absent
    f.write_text('[execution]\ncompte = "racine"\n')
    assert clone_mod.lire_compte(f) == "racine"
    for brut in ('[execution]\ncompte = "root"\n', '[execution]\ncompte = 1\n', "compte = \"racine\"\n", "[[x"):
        f.write_text(brut)
        assert clone_mod.lire_compte(f) == "invite", brut
    with pytest.raises(ErreurBanc):
        clone_mod.verifier_compte("root")
    assert '# compte = "invite"' in (PKG / "conf/sas-banc.toml").read_text()


def test_passage_racine_passe_le_compte_au_ctl(banc, monkeypatch, tmp_path):  # noqa: F811
    (tmp_path / "sas-banc.toml").write_text('[execution]\ncompte = "racine"\n')
    dossier = passage.passer(banc.echantillon, 90, banc.c)
    r = json.loads((dossier / "rapport.json").read_text())
    nom = "banc-" + r["id"]
    s = banc.sudo()
    assert r["compte"] == "racine" and json.loads((dossier / "depart.json").read_text())["compte"] == "racine"
    assert ["executer", nom, "arm", "racine"] in s and ["tuer", nom, "racine"] in s and ["relever", nom, "racine"] in s
    # deposer reste en root du clone, comme avant ; aucun verbe réseau ne dépend du compte
    assert ["deposer", nom] in s and ["preuve"] in s


def test_compte_explicite_invite_par_defaut(banc):  # noqa: F811
    dossier = passage.passer(banc.echantillon, 90, banc.c)
    assert json.loads((dossier / "rapport.json").read_text())["compte"] == "invite"
    with pytest.raises(ErreurBanc):
        passage.passer(banc.echantillon, 90, banc.c, compte="root")


# --- 2. ctl ------------------------------------------------------------------------------------------------------

def _ctl(tmp_path, *args):
    r = tmp_path / "essai"
    (r / "bin").mkdir(parents=True, exist_ok=True)
    (r / "data/lxc/sas-banc-clones" / NOM).mkdir(parents=True, exist_ok=True)
    (r / "bin/lxc-attach").write_text('#!/bin/sh\nprintf "%s\\n" "$@"\n')
    (r / "bin/lxc-attach").chmod(0o755)
    env = dict(os.environ, SECUBOX_SAS_BANC_ESSAI=str(r))
    return subprocess.run([str(CTL), *args], capture_output=True, text=True, env=env)


@pytest.mark.skipif(os.geteuid() == 0, reason="mode essai refusé sous root")
def test_ctl_compte_strict(tmp_path):
    p = _ctl(tmp_path, "executer", NOM, "arm")                     # défaut : invite
    a = p.stdout.splitlines()
    assert p.returncode == 0 and a[a.index("-u") + 1] == "1000" and a[a.index("-g") + 1] == "1000"
    # environnement de l'INVITÉ : les qemu lancés par binfmt tracent chacun dans /tmp/.banc-strace-<pid>
    assert a[a.index("/usr/bin/qemu-arm-static") + 1:][:6] == [
        "-strace", "-E", "QEMU_STRACE=1", "-E", "QEMU_LOG_FILENAME=/tmp/.banc-strace-%d", "/tmp/banc/x"]
    p = _ctl(tmp_path, "executer", NOM, "arm", "racine")
    a = p.stdout.splitlines()
    assert p.returncode == 0 and "-u" not in a and "--clear-env" in a and "/usr/bin/qemu-arm-static" in a
    for v in (["executer", NOM, "arm", "root"], ["executer", NOM, "arm", "racine", "x"], ["tuer", NOM, "0"],
              ["relever", NOM, "Racine"], ["tuer", NOM, "invite", "x"]):
        assert _ctl(tmp_path, *v).returncode == 2, v
    a = _ctl(tmp_path, "tuer", NOM, "racine").stdout.splitlines()
    assert "-u" not in a and a[-4:] == ["/bin/busybox", "kill", "-9", "-1"]
    a = _ctl(tmp_path, "relever", NOM, "racine").stdout.splitlines()
    assert "-u" not in a and a[-9:] == ["/bin/busybox", "tar", "-cf", "-", "-C", "/", "tmp", "dev/shm", "run"]
    a = _ctl(tmp_path, "relever", NOM).stdout.splitlines()
    assert a[a.index("-u") + 1] == "1000"


def test_isolement_reseau_inchange():
    """Le compte racine ne touche ni au réseau ni aux privilèges du clone : aucune capacité, no_new_privs, seccomp
    qui refuse ptrace/mount/unshare, AppArmor sans réseau brut, preuve nft avant démarrage (inchangées)."""
    conf = (PKG / "lxc/commun.conf").read_text()
    for ligne in ("lxc.cap.keep = none", "lxc.no_new_privs = 1", "lxc.apparmor.raw = deny network raw,",
                  "lxc.net.0.link = br-banc"):
        assert ligne in conf
    assert "lxc.idmap = u 0 1325000 2000" in conf
    sec = (PKG / "lxc/seccomp").read_text()
    assert "ptrace errno 1" in sec and "unshare errno 1" in sec and "mount errno 1" in sec
    ctl = CTL.read_text()
    bloc = ctl[ctl.index("  executer)"):ctl.index("  couche-haute)")]
    assert "nft" not in bloc and "ip " not in bloc and "lxc.cap" not in bloc


# --- 3. persistance, textes, traces par charge --------------------------------------------------------------------

def test_robot_trace_persistance_textes_chiffres(banc, monkeypatch):  # noqa: F811
    monkeypatch.setenv("FAUX_QEMU", "bot")
    dossier = passage.passer(banc.echantillon, 90, banc.c)
    r = json.loads((dossier / "rapport.json").read_text())
    assert r["erreur"] is None
    pers = {f["chemin"] for f in r["persistance"]}
    assert {"/etc/init.d/.kworker", "/var/spool/cron/crontabs/root", "/usr/lib/.udevd_cache", "/etc/trace"} <= pers
    # textes : journal du robot (tmpfs), crontab et init.d (couche haute) ; jamais l'ELF
    tx = {t["chemin"]: t for t in r["textes"]}
    assert "/tmp/.bot_debug.log" in tx and "/etc/init.d/.kworker" in tx and "/var/spool/cron/crontabs/root" in tx
    assert "/usr/lib/.udevd_cache" not in tx and "/tmp/bot.x86_64" not in tx
    assert all("contenu" not in t for t in r["textes"])                  # aucun contenu dans rapport.json
    assert not any(p.suffix == ".log" for p in dossier.rglob("*"))       # aucun clair sur disque
    contenus = dict(zipae.lire_tout((dossier / "textes.zip").read_bytes()))
    assert contenus[tx["/tmp/.bot_debug.log"]["entree"]] == b"[bot] c2 ipv4update.st:38\n"
    assert contenus[tx["/var/spool/cron/crontabs/root"]["entree"]] == b"@reboot /var/tmp/.systemd_journal\n"
    # traces des enfants : relevées à part, jamais listées comme fichiers du tmpfs
    assert r["traces_enfants"] == ["777.txt"] and (dossier / "traces/777.txt").exists()
    assert not any(".banc-strace" in str(f.get("chemin")) for f in r["fichiers"])
    ex = {e["chemin"]: e for e in r["executions"] if e["genre"] == "charge"}
    bot = ex["/tmp/bot.x86_64"]
    elf = b"\x7fELF" + b"\x02\x01\x01" + b"\x00" * 57
    assert bot["trace"] == "qemu" and bot["sha256"] == hashlib.sha256(elf).hexdigest() and bot["gardee"] is True
    assert bot["noms"] == ["systemd-journald"] and bot["memfd"] == ["upx"] and bot["auto_suppression"] is True
    assert "/etc/init.d/.kworker" in bot["crees"] and bot["connexions"] == ["10.101.0.1:38"]
    assert bot["renommes"] == ["/tmp/a -> /var/tmp/.systemd_journal"] and bot["forks"] == 1 and bot["setsid"] == 1
    assert bot["vivants"] == 2                    # aucun exit tracé : démons vivants jusqu'à l'échéance
    assert ex["/tmp/bot.aarch64"]["trace"] == "absente" and ex["/tmp/bot.aarch64"]["sha256"] is None
    # charge exécutée gardée CHIFFRÉE comme une charge du puits
    z = dossier / "charges" / f"{bot['sha256']}.zip"
    assert zipae.lire(z.read_bytes()) == (bot["sha256"], elf)
    # zip du passage : textes.zip et la trace enfant y sont
    _, zp, _ = rapport.construire(dossier, "gk6")
    noms = dict(zipae.lire_tout(zp))
    assert "textes.zip" in noms and noms["traces/777.txt"].startswith(b"777 prctl")
    assert f"charges/{bot['sha256']}.zip" in noms


def test_est_texte_et_bornes(tmp_path):
    assert est_texte(b"@reboot x\n") and not est_texte(b"") and not est_texte(b"a\0b")
    assert not est_texte(b"\x7fELF\x02") and est_texte("é journal".encode())
    d = tmp_path / "delta"
    (d / "etc").mkdir(parents=True)
    for i in range(40):
        (d / "etc" / f"f{i}").write_text("x")
    (d / "gros").write_text("y" * (9 << 10))
    tx = []
    couche_haute(d, textes=tx)
    assert len(tx) == 32 and all(t["chemin"].startswith("/etc/") for t in tx)


def test_tar_traces_bornees(tmp_path):
    import io
    import tarfile
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode="w") as t:
        for nom, data in ((".banc-strace-9", b"9 exit_group(0) = ?\n"), ("note", b"hello\n")):
            i = tarfile.TarInfo(nom)
            i.size = len(data)
            t.addfile(i, io.BytesIO(data))
    b.seek(0)
    tx, tr, el = [], {}, {}
    res = tmpfs_depuis_tar(b, textes=tx, elfs=el, traces=tr)
    assert [x["chemin"] for x in res] == ["/tmp/note"] and tr == {"/tmp/.banc-strace-9": b"9 exit_group(0) = ?\n"}
    assert tx == [{"chemin": "/tmp/note", "contenu": b"hello\n"}] and el == {}


def test_traces_sections_execve_et_sortie():
    s = traces.sections('1 execve("/tmp/b",{"/tmp/b",NULL}) = 0\n1 exit_group(0) = ?\n',
                        {"/tmp/.banc-strace-1": b'1 unlink("b") = -1 errno=2\n1 exit_group(0)\n'}, {})
    assert s[0]["genre"] == "echantillon" and s[0]["execve"] == ["/tmp/b"]
    assert s[1]["chemin"] == "/tmp/b" and s[1]["supprimes"] == ["b (refusé)"] and s[1]["vivants"] == 0
    assert s[1]["auto_suppression"] is True


# --- 4. API et page -----------------------------------------------------------------------------------------------

def test_api_compte_et_executions_masquees():
    spec = importlib.util.spec_from_file_location("sas_banc_api_4574_090", PKG / "api" / "main.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    assert m._compte({}) == "invite" and m._compte({"compte": "racine"}) == "racine" and m._compte({"compte": "x"}) == "invite"
    e = m._executions([{"genre": "charge", "chemin": "/tmp/b", "connexions": ["203.0.113.5:38"], "noms": ["kworker"]}])
    assert e[0]["connexions"] == ["<ip>:38"] and e[0]["noms"] == ["kworker"]


def test_page_badge_racine_traduit():
    p = (PKG / "www/sas-banc/index.html").read_text()
    assert "p.compte==='racine'" in p and 'T("banc.i.racine"' in p
    for langue in ("en-US", "de-DE", "es-ES", "it-IT"):
        d = json.loads((PKG / f"www/sas-banc/i18n/{langue}.json").read_text(encoding="utf-8"))
        assert d.get("banc.i.racine") and d.get("banc.i.racine.titre"), langue


def test_releve_dev_shm_et_run_chemins_reels():
    """0.11.2 : /dev/shm et /run du clone relevés avec /tmp, sous leur vrai chemin ; rien d'autre."""
    import io
    import tarfile
    from sas_banc.diff import tmpfs_depuis_tar
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode="w") as tar:
        for nom, x in (("tmp/a", b"1"), ("dev/shm/pkgd.armv4l", b"\x7fELF"), ("run/pkgd.mips", b"2"), ("etc/passwd", b"r")):
            i = tarfile.TarInfo(nom)
            i.size = len(x)
            tar.addfile(i, io.BytesIO(x))
    b.seek(0)
    chemins = sorted(f["chemin"] for f in tmpfs_depuis_tar(b, racine=True))
    assert chemins == ["/dev/shm/pkgd.armv4l", "/run/pkgd.mips", "/tmp/a"]
