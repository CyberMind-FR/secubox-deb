# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""HISPER phase 1 (#4536) — `joker-local [<domaine>]` : certificat joker *.<domaine> de la box elle-même (DNS-01,
acme.sh + Gandi LiveDNS, comme joker_assure pour un pair). Sans clé Gandi enregistrée : code 4, rien écrit."""
import json
import stat

from .test_relais_exclusion_pilotage_3126 import Relais, _script

DOM = "gk2.secubox.in"


def _acme(rl, cle=True):
    acme = rl.r / "root/.acme.sh"
    acme.mkdir(parents=True)
    if cle:
        (acme / "account.conf").write_text("SAVED_GANDI_LIVEDNS_TOKEN='factice'\n")
    _script(acme / "acme.sh", f"""echo "acme.sh $*" >> {rl.journal}
d="${{5#\\*.}}"; rep="{acme}/*.${{d}}_ecc"; mkdir -p "$rep"
echo CHAINE > "$rep/fullchain.cer"; echo CLE > "$rep/*.$d.key"
""")
    return acme


def _appels(rl):
    return rl.journal.read_text().splitlines() if rl.journal.exists() else []


def _audit(rl):
    f = rl.r / "var/log/secubox/audit.log"
    return [json.loads(x) for x in f.read_text().splitlines()] if f.exists() else []


def test_sans_cle_code_4_rien_ecrit(tmp_path):
    rl = Relais(tmp_path)
    _acme(rl, cle=False)
    avant = sorted(p.name for p in (rl.r / "data/haproxy/certs").iterdir())
    r = rl.lancer("joker-local")
    assert r.returncode == 4 and "Gandi" in r.stderr
    assert sorted(p.name for p in (rl.r / "data/haproxy/certs").iterdir()) == avant
    assert not any(a.startswith(("acme.sh", "haproxyctl")) for a in _appels(rl))
    assert _audit(rl) == []


def test_emet_et_installe_pem_0640(tmp_path):
    rl = Relais(tmp_path)
    _acme(rl)
    r = rl.lancer("joker-local")
    assert r.returncode == 0, r.stderr
    pem = rl.r / f"data/haproxy/certs/*.{DOM}.pem"     # domaine de la box par défaut
    assert pem.read_text() == "CHAINE\nCLE\n"
    assert stat.S_IMODE(pem.stat().st_mode) == 0o640
    a = _appels(rl)
    assert any(x.startswith("acme.sh --issue --dns dns_gandi_livedns -d *." + DOM) for x in a)
    assert "haproxyctl reload" in a
    assert [(x["evenement"], x["nom"]) for x in _audit(rl)] == [("joker_local", "*." + DOM)]


def test_deja_present_ne_reemet_pas(tmp_path):
    rl = Relais(tmp_path)
    _acme(rl)
    r = rl.lancer("joker-local", "--autre", "gk5.secubox.in")     # *.gk5 déjà en place (harnais)
    assert r.returncode == 0
    assert not any(a.startswith(("acme.sh", "haproxyctl")) for a in _appels(rl))
    assert (rl.r / "data/haproxy/certs/*.gk5.secubox.in.pem").read_text() == "joker"


def test_refuse_domaine_hors_secubox_in(tmp_path):
    rl = Relais(tmp_path)
    _acme(rl)
    for d in ("gk1.example.com", "a.gk1.secubox.in", "secubox.in", "evil-secubox.in", "GK1.secubox.in"):
        r = rl.lancer("joker-local", d)
        assert r.returncode == 2, d
    assert not any(a.startswith(("acme.sh", "haproxyctl")) for a in _appels(rl))
    assert _audit(rl) == []


def test_autre_domaine_exige_autre_et_jamais_reserve(tmp_path):
    rl = Relais(tmp_path)
    _acme(rl)
    assert rl.lancer("joker-local", "gk5.secubox.in").returncode == 2          # pas le domaine de la box
    assert rl.lancer("joker-local", "--autre", "admin.secubox.in").returncode == 2   # nom réservé
    assert rl.lancer("joker-local", DOM).returncode == 0                      # le sien, explicite
    assert not any("admin.secubox.in" in a for a in _appels(rl))


def test_echec_ne_laisse_pas_de_temporaire(tmp_path):
    rl = Relais(tmp_path)
    _acme(rl)
    _script(rl.bin / "mv", "exit 1\n")      # installation qui échoue après l'écriture du temporaire
    r = rl.lancer("joker-local")
    assert r.returncode == 1
    certs = rl.r / "data/haproxy/certs"
    assert not list(certs.glob(".joker.*")) and not (certs / f"*.{DOM}.pem").exists()
    assert _audit(rl) == []
