# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""Rapport PDF d'un passage du banc (#4574, 0.10.0) : 4 pages A4 claires, d'après la maquette approuvée.

1. verdict, tuiles, chaîne d'exécution dessinée ; 2. comportement de la copie déballée (relances), extrait de trace,
score anti-analyse ; 3. techniques ATT&CK, fichiers déposés, aperçus, réseau (contacts par port, chronologie) ;
4. contenu de l'archive, références, limites.
Uniquement les données réelles du rapport : une section vide affiche « aucune donnée ». Aucune adresse IP dans le
document hormis celle du puits (10.101.0.1) : tout texte passe par `masquer` (relevé dans `capture`, pour les tests).
"""
from __future__ import annotations

import os
import re
from datetime import datetime, timezone
from pathlib import Path

POLICES = Path(os.environ.get("SBX_SAS_BANC_POLICES", "/usr/share/fonts/truetype"))
PUITS = "10.101.0.1"
_IPV4 = re.compile(r"(?<![0-9.])(?:\d{1,3}\.){3}\d{1,3}(?![0-9.])")
_IPV6 = re.compile(r"(?<![0-9A-Za-z:])(?:[0-9A-Fa-f]{1,4}:){3,7}[0-9A-Fa-f]{1,4}(?![0-9A-Za-z:])"
                   r"|(?<![0-9A-Za-z:])[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{1,4})*::(?:[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{1,4})*)?"
                   r"(?![0-9A-Za-z:])")
_HORS_POLICE = re.compile("[\U00010000-\U0010ffff️‍]")
VIDE = "aucune donnée"

ENCRE, DOUX, FAIBLE = (20, 26, 36), (91, 102, 120), (140, 150, 165)
ROUGE, CYAN, AMBRE, VERT = (217, 48, 54), (11, 138, 168), (199, 119, 0), (29, 138, 78)
TRAIT, DOUCE = (223, 227, 234), (243, 245, 249)
ROSE, AZUR = (255, 241, 241), (241, 248, 251)
TAG = {"r": ((253, 228, 228), (165, 22, 28)), "a": ((253, 240, 216), (138, 82, 0)),
       "c": ((223, 243, 248), (7, 92, 113)), "g": ((233, 236, 241), (60, 70, 86))}
G, D, L = 14, 196, 182      # marges gauche/droite, largeur utile


def masquer(t) -> str:
    s = str(t if t is not None else "")
    s = _IPV4.sub(lambda m: m.group(0) if m.group(0) == PUITS else "<ip>", s)
    s = _IPV6.sub(lambda m: "<ip>" if m.group(0).count(":") >= 2 else m.group(0), s)
    return _HORS_POLICE.sub("", s)


def _nb(v) -> str:
    try:
        return f"{int(v):,}".replace(",", " ")
    except (TypeError, ValueError):
        return "—"


def _court(s, n: int) -> str:
    s = str(s)
    return s if len(s) <= n else s[:max(1, n - 1)] + "…"


def _classe():
    from fpdf import FPDF

    class Doc(FPDF):
        capture: list

        def normalize_text(self, text):
            t = masquer(text)
            self.capture.append(t)
            return super().normalize_text(t)

        def footer(self):
            pass

        def police(self, style="", taille=9.0, mono=False):
            self.font_family = ""
            self.set_font("mono" if mono else "dv", "" if mono else style, taille)

    return Doc


def _doc(titre: str):
    Doc = _classe()
    pdf = Doc(format="A4", unit="mm")
    pdf.capture = []
    dv = POLICES / "dejavu"
    pdf.add_font("dv", "", str(dv / "DejaVuSans.ttf"))
    pdf.add_font("dv", "B", str(dv / "DejaVuSans-Bold.ttf"))
    pdf.add_font("mono", "", str(dv / "DejaVuSansMono.ttf"))
    pdf.set_auto_page_break(False)
    pdf.set_margins(G, 14, G)
    pdf.set_title(masquer(titre))
    pdf.set_author("SecuBox")
    pdf.set_creator("secubox-sas-banc")
    return pdf


def _t(pdf, x, y, w, h, t, taille=9.0, style="", couleur=ENCRE, align="L", mono=False):
    pdf.set_xy(x, y)
    pdf.police(style, taille, mono)
    pdf.set_text_color(*couleur)
    pdf.cell(w, h, _ajuste(pdf, str(t), w), align=align)


def _ajuste(pdf, t: str, w: float) -> str:
    t = masquer(t)  # masquer avant de couper : une adresse coupée échapperait au motif
    if pdf.get_string_width(t) <= w:
        return t
    while t and pdf.get_string_width(t + "…") > w:
        t = t[:-1]
    return t + "…"


def _para(pdf, x, y, w, t, taille=9.0, style="", couleur=ENCRE, h=4.4, mono=False, lignes_max=None):
    pdf.set_xy(x, y)
    pdf.police(style, taille, mono)
    pdf.set_text_color(*couleur)
    if lignes_max:
        morceaux = pdf.multi_cell(w, h, t, align="L", dry_run=True, output="LINES")
        if len(morceaux) > lignes_max:
            t = "\n".join(morceaux[:lignes_max - 1] + [morceaux[lignes_max - 1].rstrip() + " …"])
            pdf.set_xy(x, y)
    pdf.multi_cell(w, h, t, align="L", new_x="LEFT", new_y="NEXT")
    return pdf.get_y()


def _h3(pdf, y, t):
    _t(pdf, G, y, L, 6, t, 11.5, "B")
    return y + 8


def _note(pdf, y, t, taille=7.8):
    return _para(pdf, G, y, L, t, taille, couleur=DOUX, h=3.8) + 1.5


def _tag(pdf, x, y, t, genre="g", taille=6.8):
    fond, enc = TAG[genre]
    pdf.police("B", taille)
    w = pdf.get_string_width(masquer(t)) + 3
    pdf.set_fill_color(*fond)
    pdf.rect(x, y + 0.6, w, 3.8, "F", round_corners=True, corner_radius=0.8)
    _t(pdf, x + 1.5, y + 0.5, w, 4, t, taille, "B", enc)
    return x + w + 1.5


def _pied(pdf, gauche, n):
    pdf.set_draw_color(*TRAIT)
    pdf.set_line_width(0.25)
    pdf.line(G, 282, D, 282)
    _t(pdf, G, 283.5, 150, 4, gauche, 7, couleur=DOUX)
    _t(pdf, D - 20, 283.5, 20, 4, f"{n} / 5", 7, couleur=DOUX, align="R")


def _tableau(pdf, y, colonnes, lignes, h=5.6, taille=7.6, y_max=276):
    """colonnes : [(titre, largeur, mono)] ; cellule : texte ou (texte, genre de tag). Lignes hors page : comptées."""
    pdf.police("B", 7.4)
    x = G
    for titre, w, _ in colonnes:
        _t(pdf, x + 1, y, w - 2, 5, titre, 7.4, "B", DOUX)
        x += w
    pdf.set_draw_color(*ENCRE)
    pdf.set_line_width(0.35)
    pdf.line(G, y + 5.2, D, y + 5.2)
    y += 6
    pdf.set_line_width(0.2)
    pdf.set_draw_color(*TRAIT)
    if not lignes:
        _t(pdf, G + 1, y, L, h, VIDE, taille, couleur=FAIBLE)
        return y + h + 2
    for i, ln in enumerate(lignes):
        if y + h > y_max:
            _t(pdf, G + 1, y, L, 4, f"… {len(lignes) - i} ligne(s) de plus dans rapport.json", 7, couleur=FAIBLE)
            return y + 5
        x = G
        for (titre, w, mono), v in zip(colonnes, ln):
            if isinstance(v, tuple):
                xt = _tag(pdf, x + 1, y, v[0], v[1])
                if len(v) > 2:
                    _t(pdf, xt, y + 0.5, w - (xt - x) - 1, h - 1, v[2], taille)
            else:
                _t(pdf, x + 1, y + 0.5, w - 2, h - 1, v, taille - (0.6 if mono else 0), mono=mono)
            x += w
        pdf.line(G, y + h, D, y + h)
        y += h
    return y + 2


def _barres(pdf, x, y, w, lignes, pas=5.4):
    """(libellé, valeur, rouge?)"""
    if not lignes:
        _t(pdf, x, y, w, 4, VIDE, 7.8, couleur=FAIBLE)
        return y + 6
    fort = max(v for _, v, _ in lignes) or 1
    lw, vw = 30, 10
    bw = w - lw - vw - 2
    for lib, v, rouge in lignes:
        _t(pdf, x, y, lw, 4.4, lib, 7.4)
        pdf.set_fill_color(*(ROUGE if rouge else CYAN))
        pdf.rect(x + lw, y + 1.1, max(0.8, bw * v / fort), 2.6, "F", round_corners=True, corner_radius=0.5)
        _t(pdf, x + lw + bw + 1, y, vw, 4.4, _nb(v), 7.4, couleur=DOUX, align="R")
        y += pas
    return y


def _histogramme(pdf, x, y, w, h, vals):
    if not vals or max(vals) <= 0:
        _t(pdf, x, y, w, 4, VIDE, 7.8, couleur=FAIBLE)
        return
    fort = max(vals)
    pdf.set_draw_color(201, 208, 219)
    pdf.line(x, y + h - 5, x + w, y + h - 5)
    bw = w / max(len(vals), 60)
    pdf.set_fill_color(*ROUGE)
    for i, v in enumerate(vals):
        if v > 0:
            hb = (h - 11) * v / fort
            pdf.rect(x + i * bw, y + h - 5 - hb, max(0.35, bw * 0.8), hb, "F")
    _t(pdf, x, y, w, 4, f"pic {_nb(fort)} paquets/s", 6.8, couleur=DOUX)
    _t(pdf, x, y + h - 4.5, 20, 4, "0 s", 6.8, couleur=DOUX)
    _t(pdf, x + w - 20, y + h - 4.5, 20, 4, f"{len(vals)} s", 6.8, couleur=DOUX, align="R")


# ---------------------------------------------------------------- données


def _analyse(r: dict) -> dict:
    return r["analyse"] if isinstance(r.get("analyse"), dict) else {}


def _liste(r: dict, cle: str) -> list[dict]:
    return [x for x in r.get(cle) or [] if isinstance(x, dict)]


def _techniques(r: dict) -> list[dict]:
    return [t for t in _analyse(r).get("techniques") or [] if isinstance(t, dict) and t.get("id")]


def _deposes(r: dict) -> list[dict]:
    """Fichiers relevés, un par chemin (couche haute d'abord), hors copie de l'échantillon par le banc."""
    vus, out = set(), []
    for f in _liste(r, "persistance") + _liste(r, "fichiers"):
        ch = str(f.get("chemin") or "")
        if ch and ch not in vus and not ch.startswith("/tmp/banc/"):
            vus.add(ch)
            out.append(f)
    return out


def _executions(r: dict) -> list[dict]:
    return _liste(r, "executions")


def _chaine(r: dict) -> list[dict]:
    """Étapes dessinées : sections tracées (échantillon, charges, relances) puis cibles d'execve non tracées."""
    etapes, chemins = [], set()
    for s in _executions(r):
        genre = s.get("genre") or "?"
        ch = s.get("chemin") or ("échantillon" if genre == "echantillon" else "?")
        titre = {"echantillon": "Échantillon", "charge": "Charge lancée", "relance": "Copie rejouée",
                 "emulateur": "Vu de l'hôte", "seconde": "Seconde charge"}.get(genre, genre)
        if s.get("programme") and genre == "charge":
            ch = f"{ch} ({s.get('programme')})"
        etapes.append({"t": titre, "s": f"{ch} · {_nb(s.get('appels'))} appels",
                       "trace": s.get("trace") in ("qemu", "hote")})
        chemins.add(ch)
    pers = {str(p.get("chemin")) for p in _liste(r, "persistance")}
    for s in _executions(r):
        for cible in s.get("execve") or []:
            c = str(cible)
            if c not in chemins and len(etapes) < 6:
                chemins.add(c)
                etapes.append({"t": "Exécuté nativement" if c not in pers else "Copie persistante",
                               "s": c, "trace": False, "rouge": c in pers})
    return etapes[:6]


def _nombre_traces(r: dict) -> int:
    return sum(1 for s in _executions(r) if s.get("trace") in ("qemu", "hote"))


def _bref(r: dict) -> str:
    """Résumé en une phrase, assemblé des seuls faits du rapport."""
    morceaux = []
    ex = _executions(r)
    if any(s.get("memfd") for s in ex):
        morceaux.append("l'échantillon se déballe en mémoire")
    pers = _liste(r, "persistance")
    if pers:
        morceaux.append(f"dépose une copie persistante en {pers[0].get('chemin')}")
    elif _deposes(r):
        morceaux.append(f"dépose {len(_deposes(r))} fichier(s)")
    c2 = _liste(r, "c2_groupes") or _liste(r, "c2")
    if c2:
        ports = sorted({f"{g.get('proto')}/{g.get('port')}" for g in c2})
        morceaux.append("contacte son C2 sur " + ", ".join(ports[:3]))
    elif r.get("contacts_total"):
        morceaux.append(f"établit {_nb(r.get('contacts_total'))} contact(s) réseau")
    aa = r.get("anti_analyse") if isinstance(r.get("anti_analyse"), dict) else None
    phrase = ("Pendant ce passage, " + ", ".join(morceaux) + ".") if morceaux else "Aucun effet observé pendant ce passage."
    if aa and isinstance(aa.get("score"), int):
        phrase += (f" Le banc a été reconnu en partie (score anti-analyse {aa['score']})." if aa["score"] > 0
                   else " Le bot n'a pas reconnu le banc (score anti-analyse 0).")
    if r.get("erreur"):
        phrase += f" Passage terminé en erreur : {r['erreur']}."
    return phrase


def _date(s) -> str:
    try:
        d = datetime.strptime(str(s), "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        return d.strftime("%d/%m/%Y %H:%M UTC")
    except ValueError:
        return "—"


# ---------------------------------------------------------------- pages


def _page1(pdf, r: dict):
    pdf.add_page()
    an = _analyse(r)
    _t(pdf, G, 14, 140, 4, "SecuBox · Labo d'analyses · banc", 7.6, "B", CYAN)
    titre = an.get("verdict") or f"Passage {r.get('arch', '?')}"
    y = _para(pdf, G, 19, 138, masquer(titre).strip(), 18, "B", h=7.6, lignes_max=2)
    compte = {"racine": "compte root du clone", "invite": "compte invité"}.get(r.get("compte"), "compte ?")
    y = _para(pdf, G, y + 1, 140, f"Passage {r.get('id')} · {_date(r.get('debut'))} · {r.get('arch', '?')} · "
              f"LXC jetable, {compte}, puits réseau", 8.4, couleur=DOUX, h=4)
    al = r.get("alerte") if isinstance(r.get("alerte"), dict) else None
    if al:
        lib = "Persistance" if _liste(r, "persistance") else ("Alerte rouge" if al.get("niveau") == "rouge"
                                                              else "Alerte ambre")
        coul = ROUGE if al.get("niveau") == "rouge" else AMBRE
        pdf.police("B", 9.5)
        w = pdf.get_string_width("⚠ " + lib) + 8
        pdf.set_draw_color(*coul)
        pdf.set_line_width(0.6)
        pdf.rect(D - w, 16, w, 8, round_corners=True, corner_radius=1.5)
        _t(pdf, D - w, 17, w, 6, "⚠ " + lib, 9.5, "B", coul, align="C")
    y += 4
    texte = "En bref. " + _bref(r)
    pdf.police("", 9.6)
    hb = len(pdf.multi_cell(L - 8, 4.8, texte, dry_run=True, output="LINES")) * 4.8 + 6
    pdf.set_fill_color(*ROSE)
    pdf.rect(G, y, L, hb, "F")
    pdf.set_fill_color(*ROUGE)
    pdf.rect(G, y, 1.3, hb, "F")
    _para(pdf, G + 5, y + 3, L - 8, texte, 9.6, h=4.8)
    y += hb + 5
    aa = r.get("anti_analyse") if isinstance(r.get("anti_analyse"), dict) else {}
    tuiles = [(len(_techniques(r)), "techniques ATT&CK prouvées", ROUGE),
              (len(_liste(r, "persistance")), "persistance", ROUGE),
              (r.get("contacts_total") or len(_liste(r, "contacts")), "contacts réseau", AMBRE),
              (len(_deposes(r)), "fichiers déposés", ENCRE),
              (_nombre_traces(r), "exécutions tracées", ENCRE),
              (aa.get("score") if isinstance(aa.get("score"), int) else "—", "score anti-analyse", AMBRE)]
    w = (L - 5 * 3) / 6
    for i, (v, lib, coul) in enumerate(tuiles):
        x = G + i * (w + 3)
        pdf.set_fill_color(*DOUCE)
        pdf.rect(x, y, w, 17, "F", round_corners=True, corner_radius=1.5)
        _t(pdf, x + 3, y + 2, w - 5, 8, _nb(v) if v != "—" else "—", 15, "B", coul if v not in (0, "—") else ENCRE)
        _para(pdf, x + 3, y + 10, w - 5, lib, 6.8, couleur=DOUX, h=3)
    y += 24
    y = _h3(pdf, y, "Chaîne d'exécution")
    etapes = _chaine(r)
    if not etapes:
        _t(pdf, G, y, L, 5, VIDE, 9, couleur=FAIBLE)
    else:
        n = len(etapes)
        gap = 5
        bw = (L - gap * (n - 1)) / n
        for i, e in enumerate(etapes):
            x = G + i * (bw + gap)
            col = ROUGE if e.get("rouge") else CYAN
            pdf.set_fill_color(*(ROSE if e.get("rouge") else AZUR))
            pdf.set_draw_color(*col)
            pdf.set_line_width(0.55)
            if not e["trace"]:
                pdf.set_dash_pattern(dash=1.6, gap=1.3)
            pdf.rect(x, y, bw, 30, "DF", round_corners=True, corner_radius=2)
            pdf.set_dash_pattern()
            _para(pdf, x + 2.5, y + 3, bw - 5, e["t"], 9.4, "B", h=4.2, lignes_max=2)
            _para(pdf, x + 2.5, y + 12, bw - 5, e["s"], 6.8, couleur=DOUX, h=3.2, mono=True, lignes_max=3)
            _t(pdf, x + 2.5, y + 24.5, bw - 5, 4, "tracé" if e["trace"] else "natif", 7.2, "B", col)
            if i < n - 1:
                pdf.set_draw_color(*ENCRE)
                pdf.set_line_width(0.35)
                pdf.line(x + bw, y + 15, x + bw + gap, y + 15)
        y += 34
        c2 = _liste(r, "c2_groupes")
        if c2:
            g = c2[0]
            pdf.set_draw_color(*AMBRE)
            pdf.set_line_width(0.6)
            pdf.line(G + L * 0.55, y + 2, D, y + 2)
            _t(pdf, G + L * 0.55, y + 3.5, L * 0.45, 4,
               f"C2 {g.get('proto')}/{g.get('port')} → puits ({_nb(g.get('octets'))} o)", 8, couleur=(138, 82, 0))
            y += 9
    _note(pdf, y + 2, "Encadré plein : tracé appel par appel. Pointillé : exécuté nativement, connu par ses effets "
          "seulement.")
    _pied(pdf, f"Empreinte de l'échantillon {str(r.get('sha256', ''))[:12]}… · {_nb(r.get('taille'))} o", 1)


_INTERESSANT = re.compile(r"\b(openat|open|execve|fchmodat|chmod|unlink|unlinkat|rename|renameat2?|connect|socket|"
                          r"memfd_create|bind|kill|prctl)\(")


def _extrait(texte: str, n: int = 12) -> list[str]:
    out = [ligne for ligne in texte.splitlines() if _INTERESSANT.search(ligne)]
    return [_court(masquer(x), 118) for x in out[:n]]


def _page2(pdf, r: dict, traces: dict[str, str]):
    pdf.add_page()
    rel = _liste(r, "relances")
    y = 14
    if rel:
        x = rel[0]
        s = x.get("section") or {}
        y = _h3(pdf, y, "Ce que fait la copie déballée (rejouée sous qemu)")
        y = _note(pdf, y, f"Copie {x.get('chemin')} · {str(x.get('sha256', ''))[:12]}… · {_nb(x.get('taille'))} o · "
                  f"{_nb(s.get('appels'))} appels système" + (f" · {len(rel)} copies rejouées" if len(rel) > 1 else ""))
        fichier = str(x.get("fichier") or "")
    else:
        ex = _executions(r)
        s = ex[0] if ex else {}
        y = _h3(pdf, y, "Ce que fait l'échantillon (tracé sous qemu)")
        y = _note(pdf, y, "Aucune copie déposée rejouée pendant ce passage." if ex else VIDE)
        fichier = "strace.txt"
    techs = _techniques(r)

    def lecture(*mots) -> tuple | str:
        for t in techs:
            if any(m and any(m in str(p) for p in t.get("preuves") or []) for m in mots):
                return (t["id"], "r")
        return ""

    lignes = []
    for cle, lib in (("ouverts", "Fichiers ouverts"), ("crees", "Fichiers créés"), ("renommes", "Renommés"),
                     ("supprimes", "Effacements"), ("execve", "Exécutions"), ("connexions", "Connexions"),
                     ("memfd", "Fichiers en mémoire")):
        v = [str(z) for z in s.get(cle) or []]
        if v:
            lignes.append([lib, _court(" · ".join(v[:6]), 96), lecture(*[z.split(" (")[0] for z in v])])
    y = _tableau(pdf, y, [("Étape", 34, False), ("Preuve dans la trace", 118, True), ("Lecture", 30, False)],
                 lignes, h=5.4, y_max=150)
    y = _h3(pdf, y + 2, "Extrait de la trace")
    ext = _extrait(traces.get(fichier, ""))
    if ext:
        hb = len(ext) * 3.7 + 5
        pdf.set_fill_color(15, 23, 36)
        pdf.rect(G, y, L, hb, "F", round_corners=True, corner_radius=1.5)
        for i, ligne in enumerate(ext):
            _t(pdf, G + 3, y + 2.5 + i * 3.7, L - 6, 3.6, ligne, 6.6,
               couleur=(255, 123, 127) if "= -1" in ligne else (230, 237, 246), mono=True)
        y += hb + 4
    else:
        _t(pdf, G, y, L, 5, VIDE, 8.5, couleur=FAIBLE)
        y += 8
    aa = r.get("anti_analyse") if isinstance(r.get("anti_analyse"), dict) else None
    y = _h3(pdf, y, "Contrôles anti-analyse du bot" + (f" ({aa.get('fichier')})" if aa else ""))
    if aa:
        y0 = y
        for nom, pts in aa.get("criteres") or []:
            fort = isinstance(pts, int) and pts > 0
            _t(pdf, G, y, 70, 4.6, str(nom).replace("_", " "), 8, "B" if fort else "")
            _t(pdf, G + 70, y, 16, 4.6, (f"+{pts}" if fort else str(pts)), 8, "B" if fort else "",
               ROUGE if fort else ENCRE, align="R")
            pdf.set_draw_color(*TRAIT)
            pdf.line(G, y + 4.8, G + 86, y + 4.8)
            y += 5
            if y > 262:
                break
        _t(pdf, G, y, 70, 5, "Score final", 8.4, "B")
        _t(pdf, G + 70, y, 16, 5, str(aa.get("score")), 8.4, "B", align="R")
        _para(pdf, G + 94, y0, L - 94, "Points relevés dans le journal que le bot écrit lui-même. Le seuil "
              "d'abandon du bot n'est pas connu ; il n'est pas deviné.", 7.8, couleur=DOUX, h=3.8)
    else:
        _t(pdf, G, y, L, 5, VIDE + " (aucun .bot_debug.log relevé)", 8.5, couleur=FAIBLE)
    _pied(pdf, f"Trace complète dans l'archive : {fichier}", 2)


def _page3(pdf, r: dict):
    pdf.add_page()
    y = _h3(pdf, 14, "Techniques MITRE ATT&CK prouvées")
    techs = _techniques(r)
    rouges = {"T1036.005", "T1053.003", "T1037.004", "T1222.002"}
    y = _tableau(pdf, y, [("Technique", 70, False), ("Tactique", 24, False), ("Preuve", 88, True)],
                 [[(t["id"], "r" if t["id"] in rouges else "a", str(t.get("resume") or t.get("nom") or "")), str(t.get("tactique") or "—"),
                   _court(str((t.get("preuves") or ["—"])[0]), 70)] for t in techs], y_max=110)
    y = _h3(pdf, y + 1, "Fichiers déposés")
    noms_textes = {str(t.get("chemin")) for t in _liste(r, "textes")}
    charges = {str(c.get("sha256")) for c in _executions(r) if c.get("gardee")} | \
              {str(x.get("sha256")) for x in _liste(r, "relances")}
    lignes = []
    for f in _deposes(r):
        sha = str(f.get("sha256") or "")
        ou = "textes.zip" if f.get("chemin") in noms_textes else (
            f"charges/{sha[:8]}….zip" if sha in charges else "—")
        lignes.append([str(f.get("chemin")), (str(f.get("zone") or "?"), "r" if f.get("zone") == "rootfs" else "c"),
                       _nb(f.get("taille")) + " o", sha[:8] + "…" + sha[-5:] if sha else "—", ou])
    y = _tableau(pdf, y, [("Chemin", 66, True), ("Zone", 18, False), ("Taille", 22, False), ("SHA-256", 34, True),
                          ("Dans l'archive", 42, False)], lignes, y_max=150)
    y = _h3(pdf, y + 1, "Aperçu des fichiers cités")
    y = _note(pdf, y, "Premières lignes de chaque fichier, en petites capitales : texte tel quel, binaire résumé par "
              "son en-tête. Jamais exécuté, borné à 6 lignes.", 7.2)
    aps = [a for a in r.get("apercus") or [] if isinstance(a, dict)]
    if not aps:
        _t(pdf, G, y, L, 5, VIDE, 8.5, couleur=FAIBLE)
        y += 7
    else:
        cw = (L - 4) / 2
        hb = 6 * 2.9 + 7
        for i, a in enumerate(aps[:4]):
            x = G + (i % 2) * (cw + 4)
            yy = y + (i // 2) * (hb + 3)
            pdf.set_fill_color(*DOUCE)
            pdf.set_draw_color(*TRAIT)
            pdf.set_line_width(0.25)
            pdf.rect(x, yy, cw, hb, "DF", round_corners=True, corner_radius=1.2)
            _t(pdf, x + 2, yy + 1.2, cw - 4, 3.6, f"{a.get('chemin')} · {a.get('genre')} · {_nb(a.get('taille'))} o",
               6.8, "B", CYAN, mono=True)
            for j, ligne in enumerate((a.get("lignes") or [])[:6]):
                _t(pdf, x + 2, yy + 5.4 + j * 2.9, cw - 4, 2.9, str(ligne).upper(), 5.6, couleur=(60, 70, 86),
                   mono=True)
        y += 2 * (hb + 3) if len(aps) > 2 else hb + 3
        if len(aps) > 4:
            y = _note(pdf, y, f"{len(aps) - 4} autre(s) aperçu(s) dans rapport.json (clé apercus).", 7)
    y = _h3(pdf, y + 1, "Réseau")
    cw = (L - 8) / 2
    _t(pdf, G, y, cw, 4, "Contacts par port", 7.6, couleur=DOUX)
    ports_c2 = {(g.get("proto"), g.get("port")) for g in _liste(r, "c2_groupes")}
    bar = []
    for g in _liste(r, "c2_groupes"):
        bar.append((f"{g.get('proto')}/{g.get('port')} · C2", int(g.get("flux") or 0), True))
    for g in _liste(r, "contacts_groupes"):
        if (g.get("proto"), g.get("port")) not in ports_c2:
            lib = f"{g.get('proto')}/{g.get('port')}" + (" · DNS" if g.get("port") == 53 else "")
            bar.append((lib, int(g.get("destinations") or g.get("paquets") or 0), False))
    yb = _barres(pdf, G, y + 5, cw, bar[:7])
    inc = [i for i in _analyse(r).get("inconnues") or [] if isinstance(i, dict)]
    if inc:
        _para(pdf, G, yb + 1, cw, f"C2 : signature {inc[0].get('signature')} inconnue (à identifier, jamais "
              "devinée).", 7.2, couleur=DOUX, h=3.5)
    chrono = _analyse(r).get("chronologie") or r.get("chronologie") or {}
    vals = [int(v) for v in chrono.get("paquets") or [] if isinstance(v, int)][:600]
    _t(pdf, G + cw + 8, y, cw, 4, f"Activité, paquets par seconde ({len(vals)} s)", 7.6, couleur=DOUX)
    _histogramme(pdf, G + cw + 8, y + 6, cw, 34, vals)
    _pied(pdf, f"Tout le trafic est resté dans le puits {PUITS}", 3)


def _page_extraits(pdf, r: dict):
    """#4631 : extrait de CHAQUE fichier déposé, lignes cron et contexte de persistance."""
    pdf.add_page()
    y = _h3(pdf, 14, "Persistance : cron et fichiers persistants")
    crons = _liste(r, "cron")
    pc = _liste(r, "persistance_contexte")
    if not crons and not pc:
        y = _note(pdf, y, VIDE)
    for c in crons[:8]:
        y = _para(pdf, G, y, L, f"• {c.get('fichier')} : « {c.get('ligne')} »", 8.2, mono=True, h=4, lignes_max=2)
        etat = "installée dans un répertoire cron" if c.get("installee") else \
            "déposée hors des répertoires cron (crontab à charger)"
        dep = "cible déposée par la charge" if c.get("cible_deposee") else "cible non relevée parmi les dépôts"
        y = _note(pdf, y, f"   lance {c.get('cible') or '?'} {c.get('frequence')} ; {etat} ; {dep} ; "
                  f"technique {c.get('technique')}.", 7.6)
    for p in pc[:8]:
        y = _para(pdf, G, y, L, f"• {p.get('chemin')} : {p.get('nature')}", 8.2, mono=True, h=4, lignes_max=2)
        det = []
        if p.get("copies"):
            det.append("copie identique de " + ", ".join(p["copies"][:4]))
        det.append("lancé par " + "; ".join(p["lanceurs"][:3]) if p.get("lanceurs") else "aucun lanceur relevé")
        if p.get("technique"):
            det.append(f"technique {p['technique']}")
        y = _note(pdf, y, "   " + " ; ".join(det) + ".", 7.6)
    y = _h3(pdf, y + 2, "Extrait de chaque fichier déposé")
    y = _note(pdf, y, "Jamais exécuté. Texte : premières lignes ; ELF : architecture et chaînes lisibles ; adresses "
              "masquées hors puits.", 7.2)
    ext = _liste(r, "extraits")
    if not ext:
        y = _note(pdf, y, VIDE)
    for i, e in enumerate(ext):
        lignes = [str(x) for x in (e.get("lignes") or [])][:4]
        if y + 4 + 3 * len(lignes) > 276:
            _note(pdf, y, f"… {len(ext) - i} autre(s) extrait(s) dans rapport.json (clé extraits).", 7)
            break
        _t(pdf, G, y, L, 3.8, f"{e.get('chemin')} · {e.get('genre')} · {_nb(e.get('taille'))} o", 7.4, "B", CYAN,
           mono=True)
        y += 4
        for ligne in lignes:
            _t(pdf, G + 3, y, L - 3, 3, ligne, 6.4, couleur=(60, 70, 86), mono=True)
            y += 3
        y += 1.2
    if y > 230:
        pdf.add_page()
        y = 14
    y = _h3(pdf, y + 2, "Conversations avec le C2")
    y = _note(pdf, y, "Simulateur du puits (aucun contact réel) ou relais par Tor s'il est activé. « robot → » : "
              "envoyé par l'échantillon ; « → robot » : réponse reçue. Adresses masquées hors puits.", 7.2)
    convs = _liste(r, "c2_conversations")
    if not convs:
        y = _note(pdf, y, VIDE)
    for i, c in enumerate(convs):
        lignes = [str(x) for x in (c.get("lignes") or [])][:6]
        if y + 4 + 3 * len(lignes) > 276:
            _note(pdf, y, f"… {len(convs) - i} autre(s) conversation(s) dans rapport.json (clé c2_conversations).", 7)
            break
        mode = "relais Tor (deux sens)" if c.get("mode") == "relais_tor" else \
            f"simulateur, réponse {c.get('reponse') or 'rien'}"
        if c.get("relais") and c.get("relais") != "ok":
            mode += f", relais Tor refusé ({c.get('relais')}, rien n'est sorti)"
        _t(pdf, G, y, L, 3.8, f"tcp/{c.get('port')} · {mode} · reçus {_nb(c.get('recus'))} o · renvoyés "
           f"{_nb(c.get('envoyes'))} o · {_nb(c.get('duree_ms'))} ms", 7.4, "B", CYAN, mono=True)
        y += 4
        for ligne in lignes:
            _t(pdf, G + 3, y, L - 3, 3, ligne, 6.4, couleur=(60, 70, 86), mono=True)
            y += 3
        y += 1.2
    _pied(pdf, "Extraits assainis ; contenus complets chiffrés dans l'archive", 4)


def _page4(pdf, r: dict, archive: list[str]):
    pdf.add_page()
    y = _h3(pdf, 14, "Contenu de l'archive du passage")
    y = _note(pdf, y, "Zip AES, mot de passe « infected ». Les binaires restent chiffrés à l'intérieur (zip imbriqués).")
    noms = ["rapport.json"] + [n for n in archive if n != "rapport.json"]
    expl = {"rapport.json": "rapport complet", "rapport.pdf": "ce document", "strace.txt": "trace de l'échantillon",
            "hote.txt": "trace hôte (charges natives, démons)",
            "flux.pcap": "capture réseau", "flux.jsonl": "flux vus par le puits", "textes.zip": "textes relevés",
            "scenario.json": "étapes rejouées (session)", "sortie.txt": "sortie de l'échantillon"}
    dossiers = {"relances": "trace / sortie d'une copie rejouée", "traces": "trace d'une charge lancée par binfmt",
                "c2": "octets C2 reçus par le puits", "echantillon": "l'échantillon lui-même, chiffré",
                "charges": "charge ou copie déposée, chiffrée", "catalogue": "charge servie au chargeur, chiffrée"}
    lignes = []
    for i, n in enumerate(noms[:34]):
        branche = "└── " if i == len(noms[:34]) - 1 else "├── "
        lignes.append((branche + _court(n, 52), expl.get(n) or dossiers.get(n.split("/")[0], "")))
    hb = (len(lignes) + 1) * 3.9 + 4
    pdf.set_fill_color(*DOUCE)
    pdf.rect(G, y, L, hb, "F", round_corners=True, corner_radius=1.5)
    _t(pdf, G + 3, y + 2, L - 6, 3.8, f"passage-{r.get('id')}.zip", 7.4, mono=True)
    for i, (a, b) in enumerate(lignes):
        _t(pdf, G + 3, y + 2 + (i + 1) * 3.9, 100, 3.8, a, 7.2, mono=True)
        _t(pdf, G + 104, y + 2 + (i + 1) * 3.9, L - 108, 3.8, b, 7.2, couleur=DOUX)
    y += hb + 2
    if len(noms) > 34:
        y = _note(pdf, y, f"… {len(noms) - 34} pièce(s) de plus.")
    omis = (r.get("banc") or {}).get("omis_du_zip") if isinstance(r.get("banc"), dict) else None
    if omis:
        y = _note(pdf, y, "Omis de l'archive (taille) : " + ", ".join(map(str, omis[:10])))
    y = _h3(pdf, y + 3, "Références")
    refs = [str(t.get("url") or "") for t in _techniques(r) if t.get("url")]
    y = _note(pdf, y, " · ".join(u.replace("https://", "") for u in refs) if refs else VIDE)
    y = _h3(pdf, y + 3, "Limites de ce passage")
    lim = []
    natifs = [e["s"] for e in _chaine(r) if not e["trace"]]
    if natifs:
        lim.append(f"{', '.join(natifs[:3])} s'exécute nativement : ses appels ne sont pas tracés, seuls ses effets "
                   "(fichiers, réseau) le sont.")
    if r.get("couche_haute_tronquee"):
        lim.append("Relevé de la couche haute tronqué.")
    if isinstance(r.get("strace"), dict) and r["strace"].get("tronque"):
        lim.append("Trace de l'échantillon tronquée.")
    if r.get("echeance"):
        lim.append(f"Échéance atteinte ({_nb(r.get('duree'))} s) : la charge a été arrêtée par le banc.")
    if r.get("erreur"):
        lim.append(f"Passage terminé en erreur : {r['erreur']}.")
    for cle in ("synthese_erreur", "analyse_erreur", "apercus_erreur", "anti_analyse_erreur"):
        if r.get(cle):
            lim.append(f"{cle.replace('_', ' ')} : {r[cle]}.")
    lim.append("Aucune adresse IP d'attaquant n'apparaît dans ce document ; le rapport complet est dans l'archive.")
    for x in lim:
        y = _para(pdf, G, y, L, "• " + x, 8.4, h=4.3) + 1
    _pied(pdf, f"Généré par sas-banc · base d'exploits {_analyse(r).get('kb_version') or '—'}", 5)


def generer(rapport: dict, archive: list[str] | None = None, traces: dict[str, str] | None = None,
            capture: list | None = None) -> bytes:
    """PDF du passage (octets). `archive` : noms des pièces de l'archive ; `traces` : {nom: texte} des traces lues
    (extraits) ; `capture` (tests) reçoit tout le texte écrit."""
    r = rapport if isinstance(rapport, dict) else {}
    pdf = _doc(f"Passage {r.get('id', '?')}")
    _page1(pdf, r)
    _page2(pdf, r, traces or {})
    _page3(pdf, r)
    _page_extraits(pdf, r)
    _page4(pdf, r, archive or [])
    if capture is not None:
        capture.extend(pdf.capture)
    return bytes(pdf.output())
