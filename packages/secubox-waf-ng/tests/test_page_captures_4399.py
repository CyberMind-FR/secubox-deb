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
    """#4666 : la liste des sessions du tiroir masque l'adresse ; ailleurs, la source ne sert qu'au décompte."""
    liste = PAGE[PAGE.index("function sessionsDe("):PAGE.index("function ligne(")]
    assert "masque(s.src)" in liste and liste.count("s.src") == 1
    autres = PAGE.replace("masque(s.src)", "").replace("uniq[x.src]", "").replace("[x.src]=1", "").replace("!x.src", "")
    assert "s.src" not in autres and "x.src" not in autres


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
    for e in ("🔎", "🚚", "🧪", "👻", "✅", "⛔", "⏳", "❌", "🦠", "🐛", "🕸️", "❓", "🧠", "📦", "🧬", "🎯", "🏢", "🔑", "🛡️", "🚀", "👁️", "💤"):
        assert e in h, e
    assert 'id="legende"' in h and 'id="decors"' in h
    statiques = re.findall(r'<span aria-hidden="true">[^<]+</span> <span data-i18n=', h)
    assert len(statiques) >= 4


def test_rejeu_et_regroupement_4473_4666():
    for f in ("function groupes(", "function ligneGroupe(", "function detail(", "function filtres(", "function histo(",
              "function decodeEcho(", "function resumeRegles(", "PAGE_MAX=50", "captures.grp.sans_camp",
              "@media (max-width:600px)", "sessions?limite=2000", "navigator.clipboard.writeText(ETAT.script)"):
        assert f in PAGE, f
    # l'échantillon d'echo n'est jamais interprété : texte seulement, binaire rendu en points
    dec = PAGE[PAGE.index("function decodeEcho("):PAGE.index("function normaliser(")]
    assert "textContent" not in dec and "'·'" in dec
    # rapport SOC téléchargé avec le jeton, empreinte validée
    soc = PAGE[PAGE.index("function rapportSoc("):PAGE.index("function bouton(")]
    assert "if(!/^[0-9a-f]{64}$/.test(sha||''))return;" in soc and "blobTelecharger(API_ANA+'rapport/'+sha" in soc
    bt = PAGE[PAGE.index("function blobTelecharger("):PAGE.index("// Repères")]
    assert "headers:entetes()" in bt and "h.Authorization='Bearer '+t" in PAGE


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
    assert "boutonPdf(sha)" in PAGE and "boutonPdf(x.id)" in PAGE   # #4666 : PDF d acteur dans le détail de la campagne
    bp = PAGE[PAGE.index("function boutonPdf("):PAGE.index("function boutonFiche(")]
    assert "/^([0-9a-f]{64}|[0-9a-f]{16})$/.test(cle)" in bp and "!RAP.eligibles[cle]" in bp
    fp = PAGE[PAGE.index("function fichePdf("):PAGE.index("function boutonPdf(")]
    assert "periode!=='jour'&&periode!=='semaine'" in fp and "/^\\d{4}-\\d{2}-\\d{2}$/.test(d)" in fp
    tel = PAGE[PAGE.index("function pdfTelecharger("):PAGE.index("function fichePdf(")]
    assert "r.status===202" in tel and "essai<8" in tel and "headers:entetes()" in tel and "innerHTML" not in tel
    cles = ("captures.p.rapports", "captures.rap.note", "captures.rap.prepa", "captures.rap.long", "captures.rap.absent",
            "captures.rap.acteur", "captures.rap.acteur_t", "captures.rap.jour", "captures.rap.semaine", "captures.rap.archives",
            "captures.rap.acteurs", "captures.rap.archives_jour", "captures.rap.archives_semaine", "captures.rap.aucune")
    for lg in ("en-US", "en-GB", "de-DE", "es-ES", "it-IT"):
        cat = json.loads((WWW / "i18n" / f"{lg}.json").read_text(encoding="utf-8"))
        for k in cles:
            assert k in cat and cat[k].strip(), (k, lg)
        assert cat["captures.rap.acteurs"].count("{n}") == 1 and cat["captures.rap.absent"].count("{s}") == 1


def _section(debut, fin):
    return PAGE[PAGE.index(debut):PAGE.index(fin)]


def test_structure_synthese_agregee_4666():
    """#4666 : bandeau 24 h, UN tableau agrégé par campagne, détail au clic, rapports en bande, défenses repliées."""
    html = PAGE.split("<script")[0]
    # 1. bandeau de six chiffres, avec mini-séries là où la série existe
    for t in ("tSess", "tSrc", "tEch", "tFam", "tBan", "tBanc"):
        assert f'id="{t}"' in html, t
    for h in ("hSess", "hSrc", "hEch", "hBanc"):
        assert f'id="{h}" aria-hidden="true"' in html, h
    assert 'id="maitrise"' in html
    # 2. une carte-bandeau <details> repliée par campagne (#4690), filtres en une ligne au-dessus, triées par activité récente
    assert html.count("<table") == 4 and 'id="cartes"' in html and 'id="filtres"' in html
    assert '<div class="cartes" id="cartes">' in html
    assert html.index('id="chiffres"') < html.index('id="cartes"') < html.index('id="rapports"') < html.index('id="defenses"')
    assert "q.derniere" in _section("function groupes(", "var VUE=")
    # boutons tout déplier / tout replier agissant sur les cartes de la page
    assert 'id="toutDeplier"' in html and 'id="toutReplier"' in html
    # 3. détail au clic : carte <details> native (ouverture clavier gratuite), rejeu lu seulement à l'ouverture
    lg = _section("function ligneGroupe(", "function corpsRemplir(")
    assert "cree('details','bv'" in lg and "addEventListener('toggle'" in lg and "corpsRemplir(det,corps,x,true)" in lg
    cr = _section("function corpsRemplir(", "// ── 3.")
    assert "rejeu(ETAT.sel)" in cr and "ETAT.detailDet=det" in cr
    ch = _section("function charger(){", "function chargerAnalyse(")
    assert "ETAT.ouvert" in ch and "rejeu(ETAT.sel)" in ch
    assert "jget('sessions/'" in _section("function rejeu(", "// ── 5.")
    # 4./5./6. rapports en bande, défenses et commandes repliées (pas d'attribut open)
    assert '<details class="pan" id="defenses">' in html and '<details class="pan" id="sasCmd">' in html
    defs = html[html.index('id="defenses"'):html.index('id="sasCmd"')]
    for i in ('id="sigs"', 'id="indic"', 'id="decors"', 'data-i18n="captures.observation"'):
        assert i in defs, i
    cmd = html[html.index('id="sasCmd"'):]
    for i in ('id="swCollecte"', 'id="swRedir"', 'id="swBanzai"', 'id="modules"', 'id="ech"'):
        assert i in cmd, i
    # 7. lien relatif vers le Vivarium
    assert 'href="../sas-banc/"' in html and 'data-i18n="captures.vivarium"' in html
    # chiffres : jamais inventés, « inconnu » quand la mesure manque
    assert _section("function chiffres(", "// Ligne de maîtrise").count("INCONNU()") >= 6


def test_completude_i18n_4666():
    """Toutes les clés captures.* de la page dans les cinq catalogues, mêmes variables ; aucune clé orpheline."""
    fr = dict(re.findall(r'T\("(captures\.[^"]+)","((?:[^"\\]|\\.)*)"', PAGE))
    fr.update(dict(re.findall(r'data-i18n="(captures\.[^"]+)">([^<]*)<', PAGE)))
    dyn = set(re.findall(r"'(captures\.(?:rep|suivi|res)\.[a-z_]+)'", PAGE))
    for lg in ("en-US", "en-GB", "de-DE", "es-ES", "it-IT"):
        cat = json.loads((WWW / "i18n" / f"{lg}.json").read_text(encoding="utf-8"))
        for k, v in fr.items():
            assert k in cat and cat[k].strip(), (lg, k)
            assert set(re.findall(r"\{\w+\}", v)) == set(re.findall(r"\{\w+\}", cat[k])), (lg, k)
        orphelines = {k for k in cat if k.startswith("captures.")} - set(fr) - dyn - {"captures.sw.banzai", "captures.sw.redir", "captures.sw.collecte", "captures.res.collecte", "captures.res.attente"}  # clés bâties ("captures.res."+re)
        assert not orphelines, (lg, sorted(orphelines))
