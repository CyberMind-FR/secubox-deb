# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""Corrélation `ordre_attaque` (#4650, tâche 6) : trois preuves dans l'ordre, sinon rien ; None sans strace."""
import sys
from pathlib import Path

PKG = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PKG))
sys.path.insert(0, str(PKG.parent / "secubox-sas-banc"))

from devicelab import c2, niveaux  # noqa: E402

T0 = 1765323400.0  # horloge murale de l'hôte (strace -ttt et puits partagent CLOCK_REALTIME)
DEBUT = "2025-12-09T23:36:40Z"  # = T0 en RFC 3339 UTC, comme Echange.Debut du puits
C2_IP, C2_PORT = "198.51.100.10", 4444
FICHIER = "c2/1-198.51.100.10_4444.echange.json"


def _connect(pid, t, ip, port, appel="connect"):
    if appel == "sendto":
        return (f'{pid} {T0 + t:.6f} sendto(3, "x", 1, 0, {{sa_family=AF_INET, sin_port=htons({port}), '
                f'sin_addr=inet_addr("{ip}")}}, 16) = 1')
    return (f'{pid} {T0 + t:.6f} connect(3, {{sa_family=AF_INET, sin_port=htons({port}), '
            f'sin_addr=inet_addr("{ip}")}}, 16) = 0')


def _strace(*effets, c2_pid=100):
    lignes = [
        f'1 {T0 - 7:.6f} clone(child_stack=NULL, flags=SIGCHLD) = 100',
        f'1 {T0 - 6:.6f} clone(child_stack=NULL, flags=SIGCHLD) = 300',
        f'100 {T0 - 5:.6f} execve("/tmp/bot", ["bot"], 0x0 /* 0 vars */) = 0',
        _connect(c2_pid, -2, C2_IP, C2_PORT),
        f'100 {T0 + 1:.6f} clone(child_stack=NULL, flags=CLONE_CHILD_CLEARTID|SIGCHLD <unfinished ...>',
        f'100 {T0 + 1.01:.6f} <... clone resumed>) = 101',
        f'101 {T0 + 1.02:.6f} clone(child_stack=NULL, flags=SIGCHLD) = 102',
        f'300 {T0 - 4:.6f} execve("/sbin/autre", ["autre"], 0x0 /* 0 vars */) = 0',
    ]
    return "\n".join(lignes + list(effets)) + "\n"


def _echanges(t_ms=500):
    return [{"fichier": FICHIER, "format": "echange-1", "debut": DEBUT, "port": C2_PORT, "mode": "relais_tor",
             "segments": [{"t_ms": 0, "sens": "recu", "octets": 4, "donnees": "aGVsbw=="},
                          {"t_ms": t_ms, "sens": "envoye", "octets": 9, "donnees": "YXR0YWNr",
                           "origine": "relais"}]}]


def _flux(t, ip, port, proto="tcp", octets=10, verdict="puits"):
    from datetime import datetime, timezone
    iso = datetime.fromtimestamp(T0 + t, tz=timezone.utc).isoformat().replace("+00:00", "Z")
    return {"t": iso, "proto": proto, "dest": ip, "port": port, "octets": octets, "verdict": verdict}


def _flux_c2():
    f = _flux(30, C2_IP, C2_PORT, verdict="relaye")
    f["echange"] = FICHIER
    return f


def test_ordre_vrai_positif_les_trois_preuves():
    st = _strace(_connect(102, 3, "203.0.113.50", 80))
    fl = [_flux_c2(), _flux(4, "203.0.113.50", 80, proto="tcp")]
    r = c2.ordre_attaque(_echanges(), st, fl)
    assert isinstance(r, list) and len(r) == 1
    o = r[0]
    assert o["segment"]["echange"] == FICHIER and o["segment"]["index"] == 1
    assert abs(o["ts"] - (T0 + 0.5)) < 1e-6
    assert o["comportement"] in c2.COMPORTEMENTS
    p = o["preuves"]
    assert p["strace"] and all(isinstance(n, int) for n in p["strace"])
    assert p["flux"] == [1] and p["pid_c2"] == 100


def test_ordre_sans_effet_rien():
    assert c2.ordre_attaque(_echanges(), _strace(), [_flux_c2()]) == []


def test_effet_sans_ordre_rien():
    e = _echanges()
    e[0]["segments"] = [s for s in e[0]["segments"] if s["sens"] == "recu"]
    st = _strace(_connect(102, 3, "203.0.113.50", 80))
    assert c2.ordre_attaque(e, st, [_flux_c2(), _flux(4, "203.0.113.50", 80)]) == []
    # effet AVANT le segment : pas d'ordre
    st = _strace(_connect(102, 0.1, "203.0.113.50", 80), f'300 {T0 + 30:.6f} exit_group(0) = ?')
    assert c2.ordre_attaque(_echanges(t_ms=5000), st, [_flux_c2(), _flux(1, "203.0.113.50", 80)]) == []


def test_effet_hors_fenetre_rien():
    st = _strace(_connect(102, 61, "203.0.113.50", 80))
    assert c2.ordre_attaque(_echanges(t_ms=0), st, [_flux_c2(), _flux(62, "203.0.113.50", 80)]) == []


def test_pid_non_descendant_rien():
    st = _strace(_connect(300, 3, "203.0.113.50", 80))
    assert c2.ordre_attaque(_echanges(), st, [_flux_c2(), _flux(4, "203.0.113.50", 80)]) == []


def test_sans_flux_correspondant_rien():
    st = _strace(_connect(102, 3, "203.0.113.50", 80))
    assert c2.ordre_attaque(_echanges(), st, [_flux_c2(), _flux(4, "203.0.113.51", 80)]) == []


def test_destination_deja_vue_rien():
    st = _strace(_connect(102, 3, "203.0.113.50", 80))
    fl = [_flux(-1, "203.0.113.50", 80), _flux_c2(), _flux(4, "203.0.113.50", 80)]
    assert c2.ordre_attaque(_echanges(), st, fl) == []


def test_ordre_null_sans_strace():
    fl = [_flux_c2(), _flux(4, "203.0.113.50", 80)]
    assert c2.ordre_attaque(_echanges(), None, fl) is None
    assert c2.ordre_attaque(_echanges(), "", fl) is None
    assert c2.ordre_attaque(_echanges(), "pas une trace\n", fl) is None
    # trace sans horodatage (format qemu) : inexploitable
    assert c2.ordre_attaque(_echanges(), '102 connect(3, {sin_port=htons(80), sin_addr=inet_addr("1.2.3.4")}) = 0',
                            fl) is None
    # socket C2 introuvable dans la trace : rien ne peut être dit
    st = _strace(_connect(102, 3, "203.0.113.50", 80), c2_pid=999).replace(
        f'inet_addr("{C2_IP}")', 'inet_addr("192.0.2.99")', 1)
    assert c2.ordre_attaque(_echanges(), st, fl) is None
    # horloges non alignées (trace d'un autre jour) : None
    assert c2.ordre_attaque(_echanges(), _strace().replace("17653", "16003"), fl) is None
    # flux illisible : troisième preuve impossible
    assert c2.ordre_attaque(_echanges(), _strace(_connect(102, 3, "203.0.113.50", 80)), None) is None


def test_classement_balayage_propagation_attaque_telechargement():
    ips = [f"203.0.113.{i}" for i in range(60, 68)]
    st = _strace(*[_connect(102, 3 + i / 10, ip, 37215) for i, ip in enumerate(ips)])
    fl = [_flux_c2()] + [_flux(5, ip, 37215) for ip in ips]
    assert [o["comportement"] for o in c2.ordre_attaque(_echanges(), st, fl)] == ["balayage"]

    st = _strace(_connect(102, 3, "203.0.113.70", 23))
    fl = [_flux_c2(), _flux(5, "203.0.113.70", 23, octets=40)]
    assert [o["comportement"] for o in c2.ordre_attaque(_echanges(), st, fl)] == ["propagation"]

    st = _strace(*[_connect(102, 3 + i / 10, "203.0.113.80", 53, appel="sendto") for i in range(5)])
    fl = [_flux_c2(), _flux(5, "203.0.113.80", 53, proto="udp", octets=5000)]
    assert [o["comportement"] for o in c2.ordre_attaque(_echanges(), st, fl)] == ["attaque"]

    st = _strace(_connect(102, 3, "203.0.113.90", 80))
    fl = [_flux_c2(), _flux(5, "203.0.113.90", 80, proto="http", verdict="catalogue")]
    assert [o["comportement"] for o in c2.ordre_attaque(_echanges(), st, fl)] == ["telechargement"]


def test_niveau_l4_si_ordre_et_l0_si_zero_octet():
    ordre = [{"segment": {"echange": FICHIER, "index": 1}, "ts": T0, "comportement": "balayage", "preuves": {}}]
    ev = niveaux.classer({"ordre_attaque": ordre, "octets_sortis": 0})
    n = {e["niveau"] for e in ev}
    assert "L4" in n and "L0" in n
    assert {e["niveau"] for e in niveaux.classer({"ordre_attaque": ordre, "octets_sortis": None})} == {"L4"}
    assert {e["niveau"] for e in niveaux.classer({"ordre_attaque": ordre, "octets_sortis": 12})} == {"L4"}
    assert {e["niveau"] for e in niveaux.classer({"ordre_attaque": ordre, "octets_sortis": False})} == {"L4"}
    assert niveaux.classer({"ordre_attaque": [], "octets_sortis": 0}) == []
    assert niveaux.classer({"ordre_attaque": None, "octets_sortis": 0}) == []
    assert niveaux.classer({"ordre_attaque": True, "octets_sortis": 0}) == []


def test_balayage_preexistant_non_attribue():
    """Balayeur telnet spontané avant l'ordre, keepalive ⬇️ anodin, balayage qui continue : rien."""
    avant = [_connect(102, 1.5 + i / 100, f"203.0.113.{i}", 23) for i in range(1, 4)]
    apres = [_connect(102, 3 + (i - 100) / 10, f"203.0.113.{i}", 23) for i in range(100, 110)]
    st = _strace(*(avant + apres))
    fl = [_flux_c2()] + [_flux(4, f"203.0.113.{i}", 23) for i in range(100, 110)]
    # segment crédité écarté par la règle de branche et aucun ordre prouvé : indécidable, pas « aucun ordre »
    assert c2.ordre_attaque(_echanges(t_ms=2000), st, fl) is None
    # contrôle : sans le balayage d'avant, le même ordre EST attribué (le test ne passe pas par accident)
    assert [o["comportement"] for o in c2.ordre_attaque(_echanges(t_ms=2000), _strace(*apres), fl)] == ["balayage"]


def test_connect_trace_avant_segment_compte_vu():
    # flux de cette destination fermé APRÈS le segment, mais connect tracé avant : déjà vu
    st = _strace(_connect(300, 0.1, "203.0.113.50", 80), _connect(102, 3, "203.0.113.50", 80))
    fl = [_flux_c2(), _flux(4, "203.0.113.50", 80)]
    assert c2.ordre_attaque(_echanges(), st, fl) == []


def test_deux_echanges_un_connect_un_ordre():
    e = _echanges() + _echanges(t_ms=600)
    e[1]["fichier"] = "c2/2-198.51.100.10_4444.echange.json"
    st = _strace(_connect(102, 3, "203.0.113.50", 80))
    f2 = _flux_c2()
    f2["echange"] = e[1]["fichier"]
    r = c2.ordre_attaque(e, st, [_flux_c2(), f2, _flux(4, "203.0.113.50", 80)])
    assert len(r) == 1 and r[0]["segment"]["echange"] == e[1]["fichier"]
    # même horodatage : une seule attribution, une ligne strace ne nourrit qu'un ordre
    e = _echanges() + _echanges()
    e[1]["fichier"] = "c2/2-198.51.100.10_4444.echange.json"
    assert len(c2.ordre_attaque(e, st, [_flux_c2(), f2, _flux(4, "203.0.113.50", 80)])) == 1


def test_ligne_flux_consommee_une_fois():
    st = _strace(_connect(102, 3, "203.0.113.50", 80), _connect(101, 3.5, "203.0.113.50", 80))
    r = c2.ordre_attaque(_echanges(), st, [_flux_c2(), _flux(4, "203.0.113.50", 80)])
    assert len(r) == 1 and r[0]["preuves"]["strace"] == [r[0]["preuves"]["strace"][0]]


def test_porteur_termine_avant_segment_ignore():
    st = _strace(f'100 {T0 + 0.2:.6f} exit_group(0) = ?', _connect(102, 3, "203.0.113.50", 80))
    assert c2.ordre_attaque(_echanges(), st, [_flux_c2(), _flux(4, "203.0.113.50", 80)]) is None


def test_porteur_racine_ou_shell_ancetre_none():
    fl = [_flux_c2(), _flux(4, "203.0.113.50", 80)]
    # l'init tracé (aucune naissance dans la trace) tient la socket C2
    st = _strace(_connect(102, 3, "203.0.113.50", 80), c2_pid=1)
    assert c2.ordre_attaque(_echanges(), st, fl) is None
    # un shell né dans la trace, ancêtre de tout le reste
    st = "\n".join([
        f'1 {T0 - 9:.6f} clone(child_stack=NULL, flags=SIGCHLD) = 50',
        f'50 {T0 - 8:.6f} execve("/bin/sh", ["sh"], 0x0 /* 0 vars */) = 0',
        f'50 {T0 - 7:.6f} clone(child_stack=NULL, flags=SIGCHLD) = 100',
        _connect(50, -2, C2_IP, C2_PORT),
        f'100 {T0 + 1:.6f} clone(child_stack=NULL, flags=SIGCHLD) = 102',
        _connect(102, 3, "203.0.113.50", 80)]) + "\n"
    assert c2.ordre_attaque(_echanges(), st, fl) is None


def test_pid_recycle_non_descendant():
    # 102 fait connect AVANT d'être recyclé comme fils du porteur : pas descendant à cet instant
    st = "\n".join([
        f'1 {T0 - 7:.6f} clone(child_stack=NULL, flags=SIGCHLD) = 100',
        f'1 {T0 - 6:.6f} clone(child_stack=NULL, flags=SIGCHLD) = 300',
        f'1 {T0 - 6:.6f} clone(child_stack=NULL, flags=SIGCHLD) = 102',
        _connect(100, -2, C2_IP, C2_PORT),
        _connect(102, 3, "203.0.113.50", 80),
        f'100 {T0 + 4:.6f} clone(child_stack=NULL, flags=SIGCHLD) = 102']) + "\n"
    assert c2.ordre_attaque(_echanges(), st, [_flux_c2(), _flux(4, "203.0.113.50", 80)]) == []


def test_l0_seulement_sur_entier_zero():
    ordre = [{"segment": {}, "ts": T0, "comportement": "attaque", "preuves": {}}]
    assert {e["niveau"] for e in niveaux.classer({"ordre_attaque": ordre, "octets_sortis": 0.0})} == {"L4"}


def test_ctl_trace_sendto():
    ctl = (PKG / "sbin" / "secubox-devicelabctl").read_text()
    import re
    appels = re.search(r"^TRACE_APPELS='([^']*)'", ctl, re.M).group(1).split(",")
    assert "?sendto" in appels and "?connect" in appels


def test_reponse_du_puits_jamais_un_ordre():
    """PING ⬆️ / PONG ⬇️ fabriqué par le puits, puis premier connect spontané : aucun ordre."""
    e = _echanges()
    e[0]["segments"][1].update(origine="puits", donnees="UE9ORwo=")
    st = _strace(_connect(102, 3, "203.0.113.50", 80))
    assert c2.ordre_attaque(e, st, [_flux_c2(), _flux(4, "203.0.113.50", 80)]) == []
    for origine in ("script", "emule"):
        e[0]["segments"][1]["origine"] = origine
        assert len(c2.ordre_attaque(e, st, [_flux_c2(), _flux(4, "203.0.113.50", 80)])) == 1


def test_segment_sans_origine_none():
    e = _echanges()
    del e[0]["segments"][1]["origine"]
    st = _strace(_connect(102, 3, "203.0.113.50", 80))
    assert c2.ordre_attaque(e, st, [_flux_c2(), _flux(4, "203.0.113.50", 80)]) is None


def test_vu_juste_avant_le_segment():
    # même couple tracé 0,03 s AVANT le segment (dans la tolérance de 0,05 s) par un autre processus : déjà vu
    st = _strace(_connect(300, 0.47, "203.0.113.50", 80), _connect(102, 3, "203.0.113.50", 80))
    assert c2.ordre_attaque(_echanges(), st, [_flux_c2(), _flux(4, "203.0.113.50", 80)]) == []


def _deux_segments(t2_ms):
    e = _echanges()
    e[0]["segments"].append({"t_ms": t2_ms, "sens": "envoye", "octets": 3, "donnees": "eHg=", "origine": "relais"})
    return e


def test_trace_tronquee_garde_les_ordres_prouves():
    st = _strace(_connect(102, 3, "203.0.113.50", 80))
    fl = [_flux_c2(), _flux(4, "203.0.113.50", 80)]
    e = _deux_segments(2_000_000)  # second ordre bien après la dernière ligne tracée
    r = c2.ordre_attaque(e, st, fl, tronquee=True)
    assert isinstance(r, list) and len(r) == 1 and r[0]["segment"]["index"] == 1
    # trace tronquée sans aucun ordre prouvé : le segment d'après la trace rend le tout indécidable
    st0 = _strace()
    assert c2.ordre_attaque(e, st0, [_flux_c2()], tronquee=True) is None
    # trace NON tronquée et segment hors de l'horloge de la trace : horloges incohérentes
    assert c2.ordre_attaque(e, st, fl) is None


def test_detection_troncature():
    from devicelab import passage
    assert c2.TRACE_MAX == passage.MAX_STRACE == 16 << 20
    assert c2.trace_tronquee("x" * 10) is False
    assert c2.trace_tronquee("x" * c2.TRACE_MAX) is True
    assert c2.trace_tronquee(None) is False


def test_trace_tronquee_fenetre_au_dela_de_la_fin_none():
    # segment crédité 1 s avant la dernière ligne tracée, trace tronquée, aucun effet vu : indécidable
    st = _strace(f'300 {T0 + 1.5:.6f} exit_group(0) = ?')
    assert c2.ordre_attaque(_echanges(), st, [_flux_c2()], tronquee=True) is None
    assert c2.ordre_attaque(_echanges(), st, [_flux_c2()]) == []  # non tronquée : « rien » est un constat
