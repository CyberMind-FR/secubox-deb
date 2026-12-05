# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
"""#3839 — vue « Cyber Defense Live » : contrôles statiques sur le texte de la page et sur l'onglet du SOC."""
import pathlib
import re

W = pathlib.Path(__file__).resolve().parents[1] / "www/soc"
PAGE = (W / "defense.html").read_text(encoding="utf-8")
SOC = (W / "index.html").read_text(encoding="utf-8")


def test_entete_spdx():
    assert "SPDX-License-Identifier: LicenseRef-CMSD-1.0" in PAGE


def test_aucune_autre_origine_ni_bibliotheque():
    assert "<script src=" not in PAGE.replace('<script src="/shared/dernier-releve.js"></script>', '').replace('<script src="/shared/i18n.js"></script>', '') and "<link" not in PAGE and "@import" not in PAGE
    assert not re.search(r"https?://|//[a-z0-9.-]+\.[a-z]{2,}", PAGE.replace("</", "")), "aucune URL externe"


def test_les_sept_lectures_visent_la_facade():
    assert PAGE.count("fetch(") == 1 and "'/api/v1/soc/defense'" in PAGE
    for chemin in ("/status", "/threats", "/threats/", "/actions", "/mesh", "/incidents?jours=7", "/policies"):
        assert re.search(r"lire\('" + re.escape(chemin), PAGE), chemin


def test_ecritures_limitees_au_mode_et_a_la_file():
    # écritures limitées, toutes vers la façade (require_jwt côté serveur) : mode, file, liste blanche (#3839) ;
    # jamais de confirm() natif
    assert sorted(re.findall(r"appel\('POST', ([^,]+),", PAGE)) == sorted(
        ["'/mode'", "ROUTE_GESTE[act]", "'/liste-blanche'", "'/liste-blanche/retirer'"])
    assert "ROUTE_GESTE = {approuver:'/approve', simuler:'/approve', refuser:'/refuse', reprendre:'/reprendre'}" in PAGE
    assert "confirm(" not in PAGE and "alert(" not in PAGE


def test_approbation_liee_a_l_empreinte_affichee():
    assert "{empreinte:id, simuler:act === 'simuler'}" in PAGE and "{empreinte:id}" in PAGE
    assert "props[p.empreinte] = p" in PAGE and "{id:id, simuler" not in PAGE
    g = re.search(r"function ligneProp.*?\n  }\n", PAGE, re.S).group(0)
    assert "p.etat === 'en_cours'" in g and "Reprendre" in g


def test_jeton_sous_la_cle_sbx_token():
    assert "localStorage.getItem('sbx_token')" in PAGE


def test_sections_presentes():
    for s in ("phases", "flux", "approbation", "incidents", "synthese", "maillage", "seuils"):
        assert f'id="{s}"' in PAGE, s


def test_modes_non_livres_desactives_avec_infobulle():
    for m in ("aggressive",):
        b = re.search(r'<button[^>]*data-mode="' + m + r'"[^>]*>', PAGE)
        assert b and " disabled" in b.group(0) and "seuils abaissés, réservé au banc — ouverture sur accord du propriétaire" in b.group(0), m
    for m in ("observe", "reactive", "active"):
        b = re.search(r'<button[^>]*data-mode="' + m + r'"[^>]*>', PAGE)
        assert b and " disabled" not in b.group(0), m


def test_aucune_valeur_fictive_de_la_maquette():
    assert "203.0.113.45" not in PAGE and "198.51.100" not in PAGE and not re.search(r"\b82\b", PAGE)
    assert "Menaces (24 h)" not in PAGE and "Acteurs suivis" in PAGE and "Événements 24 h" in PAGE


def test_carte_d_approbation_chargee_par_la_facade():
    m = re.search(r'<section[^>]*id="approbation".*?</section>', PAGE, re.S)
    assert m and 'id="appro-corps"' in m.group(0) and "<button" not in m.group(0)  # boutons rendus par le script
    assert "lire('/proposals')" in PAGE


def test_boutons_d_approbation_seulement_en_reactive_et_pour_un_admin():
    f = re.search(r"function rendAppro.*?\n  }\n", PAGE, re.S).group(0)
    assert "(propsMode === 'reactive' || propsMode === 'active') && propsAdmin" in f and "d.admin === true" in f
    g = re.search(r"function ligneProp.*?\n  }\n", PAGE, re.S).group(0)
    assert "(actif && p.etat === 'en_attente')" in g and "!cle ? null" in g
    for b in ("Approuver", "Refuser", "Simuler", "Confirmer", "Annuler", "mesure exceptionnelle"):
        assert b in g, b


def test_causes_affichees_et_chaines_echappees():
    f = re.search(r"function causeDe.*?\n  }\n", PAGE, re.S).group(0)
    assert "d.cause" in f and "d.error" in f and "d.bannies" in f
    for c in ("mode", "liste_blanche", "gestes_non_livres", "porteur_requis", "deja_traitee", "audit_indisponible",
              "proposition_changee", "pas_bloquee", "duree_invalide", "trop_d_adresses"):
        assert c + ":" in PAGE, c
    g = re.search(r"function ligneProp.*?\n  }\n", PAGE, re.S).group(0)
    for champ in ("p.menace_id", "p.cible", "rt.texte", "p.geste"):
        assert re.search(r"(esc|chip)\(" + re.escape(champ), g), champ


def test_bascule_de_mode_confirmee_dans_la_page():
    assert 'id="mconf"' in PAGE and "appel('POST', '/mode', {mode:cible})" in PAGE
    assert "m !== 'observe' && m !== 'reactive' && m !== 'active'" in PAGE


def test_etats_honnetes():
    assert "relevé indisponible" in PAGE and "échantillon des 7 derniers jours" in PAGE
    assert "score_max" in PAGE and "bande_max" in PAGE and "menaces_suivies" in PAGE and "evenements_24h" in PAGE


def test_rafraichissement_15s_suspendu_onglet_cache():
    assert "15000" in PAGE and "document.hidden" in PAGE and "sbxVue" in PAGE


def test_onglet_du_soc_en_tete():
    assert 'data-vue="defense.html?embed=1"' in SOC
    assert SOC.index('data-vue="defense.html?embed=1"') < SOC.index('id="t0"')


def test_incidents_signales_quand_le_waf_est_muet():
    f = re.search(r"function rendIncidents.*?\n  }\n", PAGE, re.S).group(0)
    assert "src(r, 'waf')" in f and "WAF indisponible : l\\'issue des incidents est inconnue" in f
    assert "issue inconnue" in f


def test_bandes_gardees_quand_la_base_est_indisponible():
    f = re.search(r"function rendSeuils.*?\n  }\n", PAGE, re.S).group(0)
    assert "etat_base === 'indisponible'" in f and "if (!r.ok || !r.d) {" in f
