# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""HISPER #4540 — `joker-pousser [<domaine>]` : recopie d'un joker émis ici vers le pair déclaré
([[joker_pousse]] de relais-maillage.toml), par SSH (factice : exécute la commande distante en local, racine <R>/pair),
seulement si l'empreinte diffère ; atomique, 0640, reload HAProxy du pair, audit des deux côtés, jamais le pem en sortie."""
import json
import stat
from pathlib import Path

from .test_relais_exclusion_pilotage_3126 import IP5, Relais, _script

DOM = "gk5.secubox.in"          # le harnais pose déjà *.gk5.secubox.in.pem (contenu « joker »)
SECRET = "-----BEGIN PRIVATE KEY-----SECRET-FACTICE"


def _prep(tmp_path, toml=None, distant=None):
    rl = Relais(tmp_path)
    (rl.r / f"data/haproxy/certs/*.{DOM}.pem").write_text("CHAINE\n" + SECRET + "\n")
    if toml is None:
        toml = f'[[joker_pousse]]\ndomaine = "{DOM}"\npair = "{IP5}"\n'
    (rl.r / "etc/secubox/relais-maillage.toml").write_text(toml)
    certs = rl.r / "pair/data/haproxy/certs"
    certs.mkdir(parents=True)
    (rl.r / "pair/var/log/secubox").mkdir(parents=True)
    (certs / "*.autre.secubox.in.pem").write_text("autre")
    if distant is not None:
        (certs / f"*.{DOM}.pem").write_text(distant)
    log = f'echo "$(basename "$0") $*" >> {rl.journal}\n'
    # ssh factice : journalise l'hôte (pas la commande), exécute la commande distante en local, stdin transmis
    _script(rl.bin / "ssh", f'eval "h=\\${{$(($# - 1))}}"; echo "ssh $h" >> {rl.journal}\n'
                            f'[ -e {rl.r}/SSH_KO ] && exit 255\n'
                            'export SSH_CLIENT="10.10.0.1 4242 22"; exec sh -c "${@: -1}"\n')
    _script(rl.bin / "haproxyctl", log + "exit 0\n")
    return rl, certs


def _appels(rl):
    return rl.journal.read_text().splitlines() if rl.journal.exists() else []


def _audit(p: Path):
    return [json.loads(x) for x in p.read_text().splitlines()] if p.exists() else []


def test_recopie_atomique_0640_reload_audit(tmp_path):
    rl, certs = _prep(tmp_path, distant="ancien")
    r = rl.lancer("joker-pousser")
    assert r.returncode == 0, r.stderr
    cible = certs / f"*.{DOM}.pem"
    assert cible.read_text() == "CHAINE\n" + SECRET + "\n"
    assert stat.S_IMODE(cible.stat().st_mode) == 0o640
    assert not list(certs.glob(".joker-pousse.*"))
    assert f"ssh root@{IP5}" in _appels(rl) and "haproxyctl reload" in _appels(rl)
    assert [(a["evenement"], a["nom"], a["pair"]) for a in _audit(rl.r / "var/log/secubox/audit.log")] == \
        [("joker_pousse", "*." + DOM, IP5)]
    assert [(a["evenement"], a["nom"], a["source"]) for a in _audit(rl.r / "pair/var/log/secubox/audit.log")] == \
        [("joker_pousse", "*." + DOM, "10.10.0.1")]
    assert SECRET not in r.stdout + r.stderr and "CHAINE" not in r.stdout + r.stderr


def test_identique_rien_ecrit_ni_recharge(tmp_path):
    rl, certs = _prep(tmp_path, distant="CHAINE\n" + SECRET + "\n")
    avant = (certs / f"*.{DOM}.pem").stat().st_mtime_ns
    r = rl.lancer("joker-pousser", DOM)
    assert r.returncode == 0, r.stderr
    assert "déjà à jour" in r.stdout
    assert (certs / f"*.{DOM}.pem").stat().st_mtime_ns == avant
    assert "haproxyctl reload" not in _appels(rl)
    assert _audit(rl.r / "var/log/secubox/audit.log") == []


def test_absent_chez_le_pair_installe(tmp_path):
    rl, certs = _prep(tmp_path)
    assert rl.lancer("joker-pousser").returncode == 0
    assert (certs / f"*.{DOM}.pem").exists()


def test_sans_liste_rien(tmp_path):
    rl, certs = _prep(tmp_path, toml="")
    r = rl.lancer("joker-pousser")
    assert r.returncode == 0
    assert not any(a.startswith("ssh") for a in _appels(rl))


def test_pair_hors_maillage_refuse(tmp_path):
    rl, _ = _prep(tmp_path, toml=f'[[joker_pousse]]\ndomaine = "{DOM}"\npair = "10.10.0.9"\n')
    r = rl.lancer("joker-pousser")
    assert r.returncode == 1 and "pair du maillage" in r.stderr
    assert not any(a.startswith("ssh") for a in _appels(rl))


def test_domaine_refuse(tmp_path):
    for d in ("gk5.example.com", "a.gk5.secubox.in", "x;reboot.secubox.in"):
        rl, _ = _prep(tmp_path / d.replace(";", "_"), toml=f'[[joker_pousse]]\ndomaine = "{d}"\npair = "{IP5}"\n')
        r = rl.lancer("joker-pousser")
        assert r.returncode == 1, d
        assert not any(a.startswith("ssh") for a in _appels(rl))


def test_pem_absent_refuse(tmp_path):
    rl, _ = _prep(tmp_path, toml=f'[[joker_pousse]]\ndomaine = "gk1.secubox.in"\npair = "{IP5}"\n')
    r = rl.lancer("joker-pousser")
    assert r.returncode == 1 and "absent ici" in r.stderr
    assert not any(a.startswith("ssh") for a in _appels(rl))


def test_pair_injoignable_code_1_sans_audit(tmp_path):
    rl, _ = _prep(tmp_path, distant="ancien")
    (rl.r / "SSH_KO").touch()
    r = rl.lancer("joker-pousser")
    assert r.returncode == 1 and "injoignable" in r.stdout
    assert _audit(rl.r / "var/log/secubox/audit.log") == []


def test_filtre_domaine_inconnu(tmp_path):
    rl, _ = _prep(tmp_path, distant="ancien")
    r = rl.lancer("joker-pousser", "gk9.secubox.in")
    assert r.returncode == 0 and "aucune entrée" in r.stdout
    assert not any(a.startswith("ssh") for a in _appels(rl))


def test_unites_et_paquet():
    racine = Path(__file__).resolve().parents[1]
    assert "joker-pousser" in (racine / "systemd/secubox-relais-joker-pousse.service").read_text()
    assert "OnCalendar" in (racine / "systemd/secubox-relais-joker-pousse.timer").read_text()
    assert "ExecStartPost=-/usr/sbin/secubox-relais-maillage joker-pousser" in \
        (racine / "systemd/secubox-certs-deploy-joker-pousse.conf").read_text()
    regles = (racine / "debian/rules").read_text()
    assert "secubox-relais-joker-pousse.timer" in regles and "secubox-certs-deploy.service.d" in regles
