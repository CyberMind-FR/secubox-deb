# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
"""#4399 : onglet Captures du sas telnet — lecture seule, contenu des robots jamais interprété en HTML."""
import json
import re
from pathlib import Path

WWW = Path(__file__).resolve().parents[1] / "composants/waf/www/waf"
PAGE = (WWW / "captures.html").read_text(encoding="utf-8")
INDEX = (WWW / "index.html").read_text(encoding="utf-8")


def test_jamais_innerhtml_ni_geste():
    assert "innerHTML" not in PAGE and "insertAdjacentHTML" not in PAGE and "outerHTML" not in PAGE
    # Deux POST : les gestes du sas, et la demande de partage d'un échantillon (#4460), chacun avec X-SBX-Geste.
    assert PAGE.count("method:'POST'") == 2 and PAGE.count("'X-SBX-Geste':'1'") == 2 and "confirm(" in PAGE
    assert "/api/v1/sas-telnet/" in PAGE and "/api/v1/sas-analyse/" in PAGE


def test_liens_par_empreinte_4460():
    # Liens construits à partir du sha256 validé, jamais d'appel réseau vers ces services depuis la page.
    assert "'https://www.virustotal.com/gui/file/'+sha" in PAGE and "'https://bazaar.abuse.ch/sample/'+sha+'/'" in PAGE
    assert "urlhaus.abuse.ch/browse.php?search='+encodeURIComponent(url)" in PAGE
    assert "a.rel='noopener noreferrer'" in PAGE and "a.target='_blank'" in PAGE
    assert "if(!/^[0-9a-f]{64}$/.test(sha||''))return null" in PAGE
    assert "fetch('https://" not in PAGE


def test_onglet_defense():
    assert 'data-famille="defense" data-tab="captures"' in INDEX
    assert "captures: 'captures'" in INDEX
    assert 'captures: "Sas telnet' in INDEX


def test_cles_dans_les_catalogues():
    cles = set(re.findall(r'(?:data-i18n="|T\(")(captures\.[^"]+)"', PAGE)) | {"index.onglet.captures", "index.aide.captures"}
    for f in WWW.glob("i18n/*.json"):
        cat = json.loads(f.read_text(encoding="utf-8"))
        assert not cles - cat.keys(), (f.name, cles - cat.keys())


def test_liste_masque_les_sources():
    liste = PAGE[PAGE.index("function liste()"):PAGE.index("function ligne(")]
    assert "masque(s.src)" in liste and liste.count("s.src") == 1


def test_confirmation_dans_les_deux_sens():
    g = PAGE[PAGE.index("function geste("):PAGE.index("function statut(")]
    assert "if(!confirm(q))return;" in g and "captures.sw.conf.redir.off" in g and "captures.sw.conf.collecte.off" in g
    assert "if(actif&&!confirm" not in g


def test_reperes_emoji_accessibles_4459():
    """Emoji en plus du libellé, jamais à sa place : aria-hidden, infobulle traduite, légende ; rien côté API."""
    import re
    h = PAGE if "PAGE" in globals() else open(next(p for p in __import__("glob").glob(str(__import__("pathlib").Path(__file__).resolve().parents[1] / "composants/waf/www/waf/captures.html")))).read()
    assert "s.setAttribute('aria-hidden','true')" in h and "s.title=titre||T(" in h
    assert "document.createTextNode(' '+texte)" in h  # le libellé suit toujours l'emoji
    for e in ("🔎", "🚚", "🧪", "👻", "✅", "⛔", "⏳", "❌", "🦠", "🐛", "🕸️", "❓", "🧠", "📦", "🧬", "🎯", "🏢", "🔑", "🛡️", "🚀", "👁️"):
        assert e in h, e
    assert 'id="legende"' in h and 'id="decors"' in h
    statiques = re.findall(r'<span aria-hidden="true">[^<]+</span> <span data-i18n=', h)
    assert len(statiques) >= 4


def test_groupes_par_signature_et_rejeu_4473():
    for f in ("function grouper(", "function teteGroupe(", "function corpsGroupe(", "function filtres(", "function histo(",
              "function decodeEcho(", "function resumeRegles(", "PAGE_MAX=100", "captures.grp.sans_script", "captures.grp.boucle",
              "@media (max-width:600px)", "sessions?limite=2000", "navigator.clipboard.writeText(ETAT.script)"):
        assert f in PAGE, f
    # l'échantillon d'echo n'est jamais interprété : texte seulement, binaire rendu en points
    dec = PAGE[PAGE.index("function decodeEcho("):PAGE.index("function normaliser(")]
    assert "textContent" not in dec and "'·'" in dec
    # rapport SOC téléchargé avec le jeton, empreinte validée
    soc = PAGE[PAGE.index("function rapportSoc("):PAGE.index("function chargerAnalyse(")]
    assert "if(!/^[0-9a-f]{64}$/.test(sha||''))return;" in soc and "Authorization" in soc


def test_analyse_du_banc_4574():
    an = PAGE[PAGE.index("function analyseTxt("):PAGE.index("function attaquesTxt(")]
    assert "analyseTxt(b.analyse)" in PAGE
    # liens bâtis ICI depuis des identifiants revalidés, jamais une URL reçue
    assert "/^CVE-\\d{4}-\\d{4,7}$/.test(c)" in an and "/^T\\d{4}(\\.\\d{3})?$/.test(t)" in an
    assert "'https://nvd.nist.gov/vuln/detail/'+c" in an and "'https://attack.mitre.org/techniques/'" in an
    assert "rel='noopener noreferrer'" in an and "innerHTML" not in an and ".url" not in an
    for k in ("captures.banc.score", "captures.banc.kev", "captures.banc.cibles"):
        for lg in ("en-US", "en-GB", "de-DE", "es-ES", "it-IT"):
            assert k in json.loads((WWW / "i18n" / f"{lg}.json").read_text(encoding="utf-8")), (k, lg)


def test_rapports_pdf_4574():
    """Fiches du jour et de la semaine, archives, bouton « Rapport PDF » des seuls acteurs qui ont assez de matière."""
    assert 'id="rapports"' in PAGE and "aget('rapports')" in PAGE and "rapportsTab(r[3])" in PAGE
    assert "boutonPdf(sha)" in PAGE and "boutonPdf(c.id)" in PAGE
    bp = PAGE[PAGE.index("function boutonPdf("):PAGE.index("function boutonFiche(")]
    assert "/^([0-9a-f]{64}|[0-9a-f]{16})$/.test(cle)" in bp and "!RAP.eligibles[cle]" in bp
    fp = PAGE[PAGE.index("function fichePdf("):PAGE.index("function boutonPdf(")]
    assert "periode!=='jour'&&periode!=='semaine'" in fp and "/^\\d{4}-\\d{2}-\\d{2}$/.test(d)" in fp
    tel = PAGE[PAGE.index("function pdfTelecharger("):PAGE.index("function fichePdf(")]
    assert "r.status===202" in tel and "essai<8" in tel and "Authorization" in tel and "innerHTML" not in tel
    cles = ("captures.p.rapports", "captures.rap.note", "captures.rap.prepa", "captures.rap.long", "captures.rap.absent",
            "captures.rap.acteur", "captures.rap.acteur_t", "captures.rap.jour", "captures.rap.semaine",
            "captures.rap.acteurs", "captures.rap.archives_jour", "captures.rap.archives_semaine", "captures.rap.aucune")
    for lg in ("en-US", "en-GB", "de-DE", "es-ES", "it-IT"):
        cat = json.loads((WWW / "i18n" / f"{lg}.json").read_text(encoding="utf-8"))
        for k in cles:
            assert k in cat and cat[k].strip(), (k, lg)
        assert cat["captures.rap.acteurs"].count("{n}") == 1 and cat["captures.rap.absent"].count("{s}") == 1
