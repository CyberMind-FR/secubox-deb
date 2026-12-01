# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Mode matrix (#4127) : comète dont la vitesse suit le niveau global, éclats simultanés par couche."""
import sys
from pathlib import Path

PKG = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PKG / "usr" / "lib" / "secubox-led-heartbeat"))
import ledcouches as lc  # noqa: E402


def _cfg(mode=None):
    cfg = lc.charger_config(None)
    if mode:
        cfg.mode = mode
    return cfg


def _tete(img):
    return max(range(3), key=lambda i: sum(img[i]))


def test_matrix_par_defaut_et_couches_au_choix(tmp_path):
    assert isinstance(lc.moteur(_cfg()), lc.Matrix)
    assert isinstance(lc.moteur(_cfg("couches")), lc.Ordonnanceur)
    f = tmp_path / "leds.toml"
    f.write_text('[moteur]\nmode = "disco"\n')
    assert lc.charger_config(f).mode == "matrix"           # valeur inconnue -> défaut


def test_la_comete_tourne_plus_vite_quand_le_niveau_monte():
    m = lc.moteur(_cfg())
    srcs = m.sources()

    def tours(n):
        niv = {s: 0 for s in srcs}
        niv[srcs[0]] = n
        pos = [_tete(m.comete(t / 20, m.niveau_global(niv))) for t in range(200)]   # 10 s
        return sum(1 for a, b in zip(pos, pos[1:]) if a != b)
    assert tours(0) < tours(2) < tours(3)


def test_calme_vert_critique_rouge_et_inconnu_gris():
    m = lc.moteur(_cfg())
    srcs = m.sources()
    calme = m.image(0.0, {s: 0 for s in srcs})
    assert all(px[1] >= px[0] and px[1] >= px[2] for px in calme)        # vert dominant
    crit = m.comete(0.0, lc.NIVEAU_MAX)
    assert max(px[0] for px in crit) > max(px[2] for px in crit)
    assert m.image(0.0, {}) == [m.cfg.inconnu] * 3


def test_chaque_couche_pulse_a_son_rythme_en_meme_temps():
    cfg = lc.charger_config(PKG / "etc" / "secubox" / "leds.toml")
    m = lc.moteur(cfg)
    waf = next(c for c in m.couches if c.nom == "waf")
    fw = next(c for c in m.couches if c.nom == "firewall")

    def allumages(c, rang, n):
        vus = [any(px != lc.OFF for px in m.eclats(t / 50, rang, c, n)) for t in range(320)]   # 6,4 s
        return sum(1 for a, b in zip(vus, vus[1:]) if b and not a)
    assert allumages(waf, 3, 4) > allumages(fw, 2, 1) >= 1
    niv = {s: 0 for s in m.sources()}
    niv["flux_waf_attaques"] = 3
    niv["flux_firewall_bloques"] = 2
    vus = {px for t in range(400) for px in m.image(t / 50, niv)}
    assert any(px[2] >= cfg.couleur("violet")[2] for px in vus)            # éclat violet (firewall)
    assert any(px[0] >= cfg.couleur("rose")[0] and px[2] >= cfg.couleur("rose")[2] for px in vus)  # rose (waf)


def test_peu_de_valeurs_distinctes_par_canal():
    m = lc.moteur(_cfg())
    niv = {s: 2 for s in m.sources()}
    valeurs = {px[1] for t in range(500) for px in m.image(t / 10, niv)}
    assert len(valeurs) <= 24                                              # quantifié : I²C ménagé
