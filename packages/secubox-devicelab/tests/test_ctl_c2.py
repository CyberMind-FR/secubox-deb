# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""Verbes c2 du ctl root (compteurs, c2-armer, c2-desarmer, c2-emuler) et audit étendu (ref #4650).
Le ctl tourne en mode essai : un faux `nft` (dans $R/bin) journalise chaque appel, lit son script sur l'entrée
standard et rend un JSON fixe pour les listes. Un refus ne doit appeler aucun nft ni écrire d'audit."""
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

PKG = Path(__file__).resolve().parents[1]
CTL = PKG / "sbin" / "secubox-devicelabctl"
ID = "20261210120000-0123abcd"

pytestmark = pytest.mark.skipif(os.geteuid() == 0, reason="mode essai refusé sous root")

COMPTEURS = {"nftables": [
    {"metainfo": {"version": "1.1.1"}},
    {"counter": {"family": "inet", "name": "devlab_forward_sortant", "table": "secubox_devicelab",
                 "packets": 3, "bytes": 180}},
    {"counter": {"family": "inet", "name": "devlab_hors_pont", "table": "secubox_devicelab",
                 "packets": 0, "bytes": 0}},
    {"counter": {"family": "inet", "name": "devlab_tor_c2", "table": "secubox_devicelab",
                 "packets": 7, "bytes": 900}},
]}
QUOTA = {"nftables": [
    {"metainfo": {"version": "1.1.1"}},
    {"quota": {"family": "inet", "name": "devlab_quota_tor", "table": "secubox_devicelab",
               "bytes": 2097152, "used": 900, "inv": True}},
]}


def _ctl(tmp_path, *args, env_sup=None):
    r = tmp_path / "essai"
    (r / "bin").mkdir(parents=True, exist_ok=True)
    (tmp_path / "compteurs.json").write_text(json.dumps(COMPTEURS))
    (tmp_path / "quota.json").write_text(json.dumps(QUOTA))
    trace = tmp_path / "nft.jsonl"
    nft = r / "bin" / "nft"
    nft.write_text(
        "#!/usr/bin/python3 -I\n"
        "import json, sys\n"
        "a = sys.argv[1:]\n"
        "e = sys.stdin.read() if a[-2:] == ['-f', '-'] else ''\n"
        f"open({str(trace)!r}, 'a').write(json.dumps({{'args': a, 'stdin': e}}) + '\\n')\n"
        f"import os\nif os.path.exists({str(tmp_path / 'nft-echec')!r}): sys.exit(1)\n"
        "if 'counters' in a:\n"
        f"    print(open({str(tmp_path / 'compteurs.json')!r}).read())\n"
        "elif 'quota' in a and 'list' in a:\n"
        f"    print(open({str(tmp_path / 'quota.json')!r}).read())\n")
    nft.chmod(0o755)
    env = {"SECUBOX_DEVICELAB_ESSAI": str(r), "PATH": "/usr/bin:/bin", **(env_sup or {})}
    p = subprocess.run([str(CTL), *args], capture_output=True, text=True, env=env)
    audit = r / "var/log/secubox/audit.log"
    lignes = [json.loads(x) for x in audit.read_text().splitlines()] if audit.exists() else []
    appels = [json.loads(x) for x in trace.read_text().splitlines()] if trace.exists() else []
    return p, lignes, appels, r


def test_ctl_compteurs_json(tmp_path):
    p, audit, appels, _ = _ctl(tmp_path, "compteurs")
    assert p.returncode == 0, p.stderr
    o = json.loads(p.stdout)
    assert o["devlab_forward_sortant"] == {"paquets": 3, "octets": 180}
    assert o["devlab_hors_pont"] == {"paquets": 0, "octets": 0}
    assert o["devlab_tor_c2"] == {"paquets": 7, "octets": 900}
    assert o["devlab_quota_tor"] == {"utilise": 900, "plafond": 2097152}
    assert ["-j", "list", "counters", "table", "inet", "secubox_devicelab"] in [a["args"] for a in appels]
    assert audit == []


LOT = ("flush set inet secubox_devicelab c2_canal\n"
       "reset quota inet secubox_devicelab devlab_quota_tor\n"
       "reset counter inet secubox_devicelab devlab_forward_sortant\n"
       "reset counter inet secubox_devicelab devlab_hors_pont\n"
       "reset counter inet secubox_devicelab devlab_tor_c2\n"
       "add element inet secubox_devicelab c2_canal { 203.0.113.7 . 23 }\n")


def _aut(r):
    return r / "run/secubox-devicelab-c2" / f"c2-autorise-{ID}.json"


def test_ctl_armer_ecrit_jeu_et_audite(tmp_path):
    p, audit, appels, r = _ctl(tmp_path, "c2-armer", ID, "203.0.113.7:23", "relais")
    assert p.returncode == 0, p.stderr
    # UN seul lot atomique : vidage, remises à zéro, pose de l'unique entrée — dans cet ordre.
    assert [a["args"] for a in appels] == [["-f", "-"]]
    assert appels[0]["stdin"] == LOT
    d = json.loads(_aut(r).read_text())
    assert d["passage"] == ID and d["destination"] == "203.0.113.7:23" and isinstance(d["arme_a"], int)
    assert d["mode"] == "relais"
    assert not _canal(r).exists()
    assert oct(_aut(r).stat().st_mode & 0o777) == "0o640"
    assert oct(_aut(r).parent.stat().st_mode & 0o777) == "0o750"
    assert [(x["event"], x["passage"], x["raison"]) for x in audit] == \
        [("devicelab_c2_capture_armee", ID, "203.0.113.7:23_relais")]


def _canal(r):
    return r / "run/secubox-devicelab-c2" / f"c2-canal-{ID}.json"


def test_ctl_armer_canal_n_ecrit_jamais_l_autorisation_de_relais(tmp_path):
    """I2 (#4650) : rejeu et émulé arment le canal (même lot nft) mais n'écrivent que c2-canal-ID.json, que le puits
    n'accepte jamais comme permission de relais ; audité avec le mode."""
    p, audit, appels, r = _ctl(tmp_path, "c2-armer", ID, "203.0.113.7:23", "canal")
    assert p.returncode == 0, p.stderr
    assert [a["args"] for a in appels] == [["-f", "-"]] and appels[0]["stdin"] == LOT
    assert not _aut(r).exists()
    d = json.loads(_canal(r).read_text())
    assert d["passage"] == ID and d["destination"] == "203.0.113.7:23" and d["mode"] == "canal"
    assert oct(_canal(r).stat().st_mode & 0o777) == "0o640"
    assert [(x["event"], x["passage"], x["raison"]) for x in audit] == \
        [("devicelab_c2_canal_arme", ID, "203.0.113.7:23_canal")]


def test_ctl_armer_retire_l_autorisation_de_l_autre_mode(tmp_path):
    p, _, _, r = _ctl(tmp_path, "c2-armer", ID, "203.0.113.7:23", "relais")
    assert p.returncode == 0 and _aut(r).exists()
    p, _, _, r = _ctl(tmp_path, "c2-armer", ID, "203.0.113.7:23", "canal")
    assert p.returncode == 0 and not _aut(r).exists() and _canal(r).exists()


def test_ctl_desarmer_et_purger_retirent_le_canal(tmp_path):
    for verbe in (["c2-desarmer", ID, "fin"], ["c2-purger", "debut_passage"]):
        p, _, _, r = _ctl(tmp_path, "c2-armer", ID, "203.0.113.7:23", "canal")
        assert p.returncode == 0 and _canal(r).exists()
        p, _, _, _ = _ctl(tmp_path, *verbe)
        assert p.returncode == 0, p.stderr
        assert not _canal(r).exists()


def test_ctl_armer_echec_nft_audite_et_sans_autorisation(tmp_path):
    (tmp_path / "nft-echec").touch()
    p, audit, _, r = _ctl(tmp_path, "c2-armer", ID, "203.0.113.7:23", "relais")
    assert p.returncode != 0
    assert [(x["event"], x["passage"], x["raison"]) for x in audit] == [("devicelab_refus", ID, "nft_echec")]
    assert not _aut(r).exists()


def test_lot_armer_accepte_par_nft(tmp_path):
    """Syntaxe du lot vérifiée par le vrai nft dans un espace de noms réseau non privilégié."""
    if not shutil.which("nft") or not shutil.which("unshare"):
        pytest.skip("nft/unshare absents")
    table = (PKG / "nft/secubox-devicelab.nft").read_text().replace('"secubox-devicelab"', '"root"')
    (tmp_path / "t.nft").write_text(table)
    (tmp_path / "b.nft").write_text(LOT)
    p = subprocess.run(["unshare", "-rn", "sh", "-c",
                        f"nft -f {tmp_path}/t.nft || exit 77; nft -c -f {tmp_path}/b.nft && nft -f {tmp_path}/b.nft"
                        f" >/dev/null && nft -f {tmp_path}/b.nft >/dev/null && "
                        "nft list set inet secubox_devicelab c2_canal"], capture_output=True, text=True)
    if p.returncode == 77 or "Operation not permitted" in p.stderr:
        pytest.skip("espace de noms non privilégié indisponible")
    assert p.returncode == 0, p.stderr
    assert "elements = { 203.0.113.7 . 23 }" in p.stdout


@pytest.mark.parametrize("cas", ["lien", "proprietaire"])
def test_ctl_armer_refuse_repertoire_c2_douteux(tmp_path, cas):
    r = tmp_path / "essai"
    (r / "run").mkdir(parents=True)
    env = None
    if cas == "lien":
        (tmp_path / "ailleurs").mkdir()
        (r / "run/secubox-devicelab-c2").symlink_to(tmp_path / "ailleurs")
    else:
        (r / "run/secubox-devicelab-c2").mkdir()
        env = {"SECUBOX_DEVICELAB_ESSAI_PROPRIO": "12345"}  # attendu ≠ propriétaire réel (root en production)
    p, audit, appels, _ = _ctl(tmp_path, "c2-armer", ID, "203.0.113.7:23", "relais", env_sup=env)
    assert p.returncode != 0
    assert appels == []
    assert [(x["event"], x["raison"]) for x in audit] == [("devicelab_refus", "c2_repertoire")]
    assert not list((tmp_path / "ailleurs").iterdir()) if cas == "lien" else True


def test_ctl_attaque_lien_a_la_place_du_repertoire_refusee(tmp_path):
    """Ancienne attaque (C1) : le répertoire des autorisations remplacé par un lien vers un répertoire de l'attaquant."""
    r = tmp_path / "essai"
    p, _, _, _ = _ctl(tmp_path, "c2-armer", ID, "203.0.113.7:23", "relais")
    assert p.returncode == 0, p.stderr
    d = r / "run/secubox-devicelab-c2"
    shutil.rmtree(d)
    (tmp_path / "attaquant").mkdir()
    d.symlink_to(tmp_path / "attaquant")
    for args in (["c2-armer", ID, "203.0.113.7:23", "relais"], ["c2-desarmer", ID, "fin"]):
        p, audit, _, _ = _ctl(tmp_path, *args)
        assert p.returncode != 0
        assert audit[-1]["event"] == "devicelab_refus" and audit[-1]["raison"] == "c2_repertoire"
    assert list((tmp_path / "attaquant").iterdir()) == []


def test_chemin_autorisations_sous_run_a_root():
    """Le parent du répertoire des autorisations est /run (écrit par root seul), jamais un répertoire du service."""
    ctl = CTL.read_text()
    m = re.search(r"^C2AUT=\$R(\S+)$", ctl, re.M)
    assert m and m.group(1) == "/run/secubox-devicelab-c2"
    assert str(Path(m.group(1)).parent) == "/run"
    assert "/run/secubox-devicelab/c2" not in ctl
    t = (PKG / "debian/secubox-devicelab.tmpfiles").read_text()
    assert "d /run/secubox-devicelab-c2 0750 root secubox-devicelab -" in t.splitlines()
    unite = (PKG / "systemd/secubox-devicelab-api.service").read_text()
    assert "ReadOnlyPaths=-/run/secubox-devicelab-c2" in unite
    aa = (PKG / "apparmor/secubox-devicelab-api").read_text()
    assert "/run/secubox-devicelab-c2/c2-autorise-*.json r," in aa
    pa = (PKG / "apparmor/secubox-devicelab-puits").read_text()
    assert "/run/secubox-devicelab-c2/c2-canal-*.json r," in pa


def test_ctl_armer_remplace_l_autorisation_sans_suivre_de_lien(tmp_path):
    r = tmp_path / "essai"
    (r / "run/secubox-devicelab-c2").mkdir(parents=True)
    cible = tmp_path / "victime.txt"
    cible.write_text("intact")
    _aut(r).symlink_to(cible)
    p, _, _, _ = _ctl(tmp_path, "c2-armer", ID, "203.0.113.7:23", "relais")
    assert p.returncode == 0, p.stderr
    assert cible.read_text() == "intact"
    assert not _aut(r).is_symlink()


def test_ctl_desarmer_vide_jeu_et_audite(tmp_path):
    r = tmp_path / "essai"
    (r / "run/secubox-devicelab-c2").mkdir(parents=True)
    aut = _aut(r)
    aut.write_text("{}")
    p, audit, appels, _ = _ctl(tmp_path, "c2-desarmer", ID, "fin_de_passage")
    assert p.returncode == 0, p.stderr
    assert ["flush", "set", "inet", "secubox_devicelab", "c2_canal"] in [a["args"] for a in appels]
    assert not aut.exists()
    assert [(x["event"], x["passage"], x["raison"]) for x in audit] == \
        [("devicelab_c2_desarme", ID, "fin_de_passage")]


SHA = "ab" * 32


def _emule(r):
    return r / "run/secubox-devicelab-c2" / f"c2-emule-{ID}.json"


def test_ctl_emuler_audite_puis_autorise_sans_nft(tmp_path):
    p, audit, appels, r = _ctl(tmp_path, "c2-emuler", ID, "attaque_udp_flood", SHA)
    assert p.returncode == 0, p.stderr
    assert appels == []
    assert [(x["event"], x["passage"], x["raison"]) for x in audit] == \
        [("devicelab_c2_emule", ID, "attaque_udp_flood")]
    a = _emule(r)
    assert json.loads(a.read_text()) == {"passage": ID, "commande_id": "attaque_udp_flood", "sha256": SHA}
    assert a.stat().st_mode & 0o777 == 0o640
    assert not list(a.parent.glob(".c2-emule-*"))  # temporaire renommé


def test_ctl_emuler_remplace_lien_sans_le_suivre(tmp_path):
    r = tmp_path / "essai"
    (r / "run/secubox-devicelab-c2").mkdir(parents=True)
    cible = tmp_path / "victime.txt"
    cible.write_text("intact")
    _emule(r).symlink_to(cible)
    p, _, _, _ = _ctl(tmp_path, "c2-emuler", ID, "udp", SHA)
    assert p.returncode == 0, p.stderr
    assert cible.read_text() == "intact" and not _emule(r).is_symlink()


def test_ctl_emuler_audit_impossible_rien_autorise(tmp_path):
    r = tmp_path / "essai"
    (r / "var/log/secubox/audit.log").mkdir(parents=True)  # journal en échec (répertoire à la place du fichier)
    (r / "bin").mkdir(parents=True)
    p = subprocess.run([str(CTL), "c2-emuler", ID, "udp", SHA], capture_output=True, text=True,
                       env={"SECUBOX_DEVICELAB_ESSAI": str(r), "PATH": "/usr/bin:/bin"})
    assert p.returncode != 0 and not _emule(r).exists()


def test_ctl_emule_retirer_desarmer_purger(tmp_path):
    r = tmp_path / "essai"
    (r / "run/secubox-devicelab-c2").mkdir(parents=True)
    for verbe in (["c2-emule-retirer", ID], ["c2-desarmer", ID, "fin"], ["c2-purger", "debut_passage"]):
        _emule(r).write_text("{}")
        autre = r / "run/secubox-devicelab-c2" / "c2-emule-20261210120000-ffffffff.json"
        autre.write_text("{}")
        p, _, _, _ = _ctl(tmp_path, *verbe)
        assert p.returncode == 0, p.stderr
        assert not _emule(r).exists()
        assert autre.exists() is (verbe[0] != "c2-purger")
        autre.unlink(missing_ok=True)


MAUVAIS = [
    ["c2-armer", ID, "203.0.113.7:23\nflush ruleset", "relais"],
    ["c2-armer", ID, "203.0.113.7:23\r", "relais"],
    ["c2-armer", ID, "203.0.113.7:23;reboot", "relais"],
    ["c2-armer", ID, "203.0.113.7:23 } ; flush ruleset ; add element x { 1.1.1.1 . 1", "relais"],
    ["c2-armer", ID, "$(id):23", "relais"],
    ["c2-armer", ID + "\nx", "203.0.113.7:23", "relais"],
    ["c2-armer", ID, "203.0.113.256:23", "relais"],
    ["c2-armer", ID, "203.0.113.7:0", "relais"],
    ["c2-armer", ID, "203.0.113.7:65536", "relais"],
    ["c2-armer", ID, "203.0.113.7:023", "relais"],
    ["c2-armer", ID, "203.0.113.07:23", "relais"],
    ["c2-armer", ID, "203.0.113.7", "relais"],
    ["c2-armer", ID, "c2.example.org:23", "relais"],
    ["c2-armer", ID, "[2001:db8::1]:23", "relais"],
    ["c2-armer", ID, "127.0.0.1:9050", "relais"],
    ["c2-armer", ID, "127.1.2.3:80", "relais"],
    ["c2-armer", ID, "10.102.0.1:19998", "relais"],
    ["c2-armer", ID, "10.102.0.77:23", "relais"],
    ["c2-armer", ID, "0.0.0.0:23", "relais"],
    ["c2-armer", ID, "255.255.255.255:23", "relais"],
    ["c2-armer", ID, "224.0.0.1:23", "relais"],
    ["c2-armer", ID],
    ["c2-armer", ID, "203.0.113.7:23", "en-trop"],
    ["c2-armer", ID, "203.0.113.7:23"],
    ["c2-armer", ID, "203.0.113.7:23", "relais", "en-trop"],
    ["c2-armer", ID, "203.0.113.7:23", "Relais"],
    ["c2-armer", ID, "203.0.113.7:23", "relais\n"],
    ["c2-armer", ID, "203.0.113.7:23", "canal;reboot"],
    ["c2-desarmer", ID, "fin\nx"],
    ["c2-desarmer", ID, "Raison Libre"],
    ["c2-desarmer", ID + "\n", "fin"],
    ["c2-desarmer", "../x", "fin"],
    ["c2-armer", ID, "10.0.0.5:23", "relais"],
    ["c2-armer", ID, "172.16.0.1:23", "relais"],
    ["c2-armer", ID, "172.31.255.254:23", "relais"],
    ["c2-armer", ID, "192.168.1.1:23", "relais"],
    ["c2-armer", ID, "100.64.0.1:23", "relais"],
    ["c2-armer", ID, "100.127.255.1:23", "relais"],
    ["c2-armer", ID, "169.254.1.1:23", "relais"],
    ["c2-emuler", ID + "\n", "x", SHA],
    ["c2-emuler", ID],
    ["c2-emuler", ID, "x"],
    ["c2-emuler", ID, "Attaque", SHA],
    ["c2-emuler", ID, "x" * 33, SHA],
    ["c2-emuler", ID, "a\nb", SHA],
    ["c2-emuler", ID, "a b", SHA],
    ["c2-emuler", ID, "x", SHA, "en-trop"],
    ["c2-emuler", ID, "x", SHA.upper()],
    ["c2-emuler", ID, "x", SHA[:-1]],
    ["c2-emuler", ID, "x", SHA + "0"],
    ["c2-emuler", ID, "x", SHA[:-1] + "\n"],
    ["c2-emuler", ID, "x", "g" * 64],
    ["c2-emule-retirer", ID + "\n"],
    ["c2-emule-retirer", "../x"],
    ["c2-emule-retirer", ID, "en-trop"],
    ["compteurs", "en-trop"],
]


@pytest.mark.parametrize("args", MAUVAIS, ids=range(len(MAUVAIS)))
def test_ctl_refuse_argument_multiligne(tmp_path, args):
    """Review Focus 1 : destination/session multiligne ou à métacaractères ⇒ rc≠0, aucun appel nft, aucun audit."""
    p, audit, appels, r = _ctl(tmp_path, *args)
    assert p.returncode != 0
    assert appels == []
    assert audit == []
    assert not list((r / "run").rglob("c2-*")) if (r / "run").exists() else True


@pytest.mark.parametrize("dest", ["172.15.255.1:23", "172.32.0.1:23", "100.63.0.1:23", "100.128.0.1:23",
                                  "11.0.0.1:23", "192.169.0.1:23", "203.0.113.7:65535"])
def test_ctl_armer_accepte_hors_plages_privees(tmp_path, dest):
    p, _, _, _ = _ctl(tmp_path, "c2-armer", ID, dest, "relais")
    assert p.returncode == 0, p.stderr


@pytest.mark.parametrize("ev", ["devicelab_c2_inconnu", "devicelab_c2_capture_armee\n", "banc_refus", "autre"])
def test_ctl_audit_rejette_evenement_inconnu(tmp_path, ev):
    p, audit, appels, _ = _ctl(tmp_path, "audit", ev, ID, "raison")
    assert p.returncode != 0
    assert audit == [] and appels == []


@pytest.mark.parametrize("ev", ["devicelab_c2_capture_armee", "devicelab_c2_desarme", "devicelab_c2_emule",
                                "devicelab_refus", "devicelab_passage", "devicelab_alerte"])
def test_ctl_audit_liste_blanche_etendue(tmp_path, ev):
    p, audit, _, _ = _ctl(tmp_path, "audit", ev, ID, "raison")
    assert p.returncode == 0, p.stderr
    assert [x["event"] for x in audit] == [ev]


def test_ctl_purger_vide_tout_et_audite(tmp_path):
    """C1 (#4650) : un passage tué laisse le relais armé ; c2-purger (sans identifiant) vide le jeu, retire TOUTES les
    autorisations root et le réglage c2.json (relais inactif : le puits retombe sur « rien »), idempotent, audité."""
    r = tmp_path / "essai"
    (r / "run/secubox-devicelab-c2").mkdir(parents=True)
    (r / "run/secubox-devicelab").mkdir(parents=True)
    a1 = _aut(r)
    a1.write_text("{}")
    a2 = a1.with_name("c2-autorise-20261210110000-ffffffff.json")
    a2.write_text("{}")
    garde = a1.with_name("autre.txt")
    garde.write_text("x")
    (r / "run/secubox-devicelab/c2.json").write_text('{"reponse":"rien","relais":{"actif":true}}')
    p, audit, appels, _ = _ctl(tmp_path, "c2-purger", "debut_passage")
    assert p.returncode == 0, p.stderr
    assert ["flush", "set", "inet", "secubox_devicelab", "c2_canal"] in [a["args"] for a in appels]
    assert not a1.exists() and not a2.exists() and garde.exists()
    assert not (r / "run/secubox-devicelab/c2.json").exists()
    assert [(x["event"], x["passage"], x["raison"]) for x in audit] == \
        [("devicelab_c2_desarme", "-", "debut_passage")]
    p, audit, _, _ = _ctl(tmp_path, "c2-purger", "arret_service")  # idempotent
    assert p.returncode == 0, p.stderr


def test_ctl_purger_lien_c2json_non_suivi(tmp_path):
    r = tmp_path / "essai"
    (r / "run/secubox-devicelab").mkdir(parents=True)
    cible = tmp_path / "precieux"
    cible.write_text("garde")
    (r / "run/secubox-devicelab/c2.json").symlink_to(cible)
    p, _, _, _ = _ctl(tmp_path, "c2-purger", "debut_passage")
    assert p.returncode == 0, p.stderr
    assert cible.read_text() == "garde" and not (r / "run/secubox-devicelab/c2.json").is_symlink()


@pytest.mark.parametrize("args", [["c2-purger"], ["c2-purger", "a\nb"], ["c2-purger", "x;reboot"],
                                  ["c2-purger", "fin", "plus"], ["c2-purger", "A" * 41]])
def test_ctl_purger_refuse_argument(tmp_path, args):
    p, audit, appels, _ = _ctl(tmp_path, *args)
    assert p.returncode != 0 and appels == []


def test_ctl_purger_echec_nft_refuse(tmp_path):
    (tmp_path / "nft-echec").touch()
    p, audit, _, _ = _ctl(tmp_path, "c2-purger", "debut_passage")
    assert p.returncode != 0
    assert ("devicelab_refus", "-", "nft_echec") in [(x["event"], x["passage"], x["raison"]) for x in audit]


@pytest.mark.parametrize("args", [["c2-purger", "debut_passage"], ["c2-desarmer", ID, "fin_passage"]])
def test_ctl_echec_nft_retire_quand_meme_les_fichiers(tmp_path, args):
    """I-N1 (#4650) : flush nft en échec ⇒ refus audité, mais APRÈS le retrait de l'autorisation root et de c2.json."""
    r = tmp_path / "essai"
    (r / "run/secubox-devicelab-c2").mkdir(parents=True)
    (r / "run/secubox-devicelab").mkdir(parents=True)
    _aut(r).write_text("{}")
    c2j = r / "run/secubox-devicelab/c2.json"
    c2j.write_text('{"reponse":"rien","relais":{"actif":true}}')
    (tmp_path / "nft-echec").touch()
    p, audit, _, _ = _ctl(tmp_path, *args)
    assert p.returncode != 0
    assert not _aut(r).exists() and not c2j.exists()
    ident = ID if args[0] == "c2-desarmer" else "-"
    assert ("devicelab_refus", ident, "nft_echec") in [(x["event"], x["passage"], x["raison"]) for x in audit]
