// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

// Profil déduit des populations et ruptures par couches (#4005), lus dans le relevé GET /api/v1/waf/populations
// (champs `profil`, `lecture`, `retours` de chaque population ; `ruptures` du relevé). Script classique : pose
// window.SbxProfil, aucune lecture réseau. User-agents, vhosts et classes de pages viennent d'attaquants : TOUT passe
// par textContent. Une mesure absente s'écrit « — », jamais un zéro inventé. La lecture est produite par des règles
// côté box (api/profil.py) : la page l'affiche telle quelle, sans rien en déduire.
(function (w) {
  "use strict";

  var NS = "http://www.w3.org/2000/svg", MAX_PROFILS = 4;
  var FENETRES = ["1h", "8h", "1j", "7j"];

  // #4427 : textes par clés du catalogue (sbxI18n), français en repli ; nombres dans la langue de la page.
  function T(k, fr, v) { return w.sbxI18n ? w.sbxI18n.T(k, fr, v) : fr.replace(/\{(\w+)\}/g, function (m, x) { return v && x in v ? v[x] : m; }); }
  function loc() { return (w.sbxI18n && w.sbxI18n.langue && w.sbxI18n.langue()) || "fr-FR"; }
  function nombre(v) { return typeof v === "number" && isFinite(v); }
  function nb(v) { return nombre(v) ? Math.round(v).toLocaleString(loc()) : "—"; }
  function duree(s) {
    if (s < 3600) return T("profil.duree.min", "{n} min", { n: Math.max(1, Math.round(s / 60)) });
    if (s < 2 * 86400) return T("profil.duree.h", "{n} h", { n: Math.round(s / 3600) });
    return T("profil.duree.j", "{n} j", { n: Math.round(s / 86400) });
  }
  // Phrases de lecture (#4005) : recomposées dans la langue de la page à partir de `code` et `params` (#4427) ; code
  // inconnu ou relevé antérieur sans `params` : le texte de la box tel quel (français).
  var LECTURES = {
    empreinte_unique: "Empreinte unique : 1 user-agent pour 100 % des requêtes.",
    empreinte_dominante: "Empreinte dominante : un même user-agent pour {part} % des requêtes ({ua} user-agents au total).",
    empreinte_majoritaire: "Empreinte majoritaire : un même user-agent pour {part} % des requêtes ({ua} user-agents au total).",
    empreintes_variees: "Empreintes variées : {ua} user-agents distincts pour {requetes} requêtes.",
    empreinte_ciblee: "Empreinte ciblée : ce user-agent vise {cible} pour {part} % de ses requêtes.",
    lecture_seule: "Lecture seule : {part} % de GET.",
    pages_visees: "Pages visées : {liste}.",
    cible_unique: "Cible unique : {part} % des requêtes sur {cible}.",
    infrastructure_louee: "Infrastructure louée : {part} % d'adresses chez des hébergeurs/proxys.",
    dispersion: "Dispersion : {adresses} adresses sur {blocs} réseaux /24.",
    adresses_jetables: "Adresses jetables : {retours} retours sur {relachees} relâchées{delai}.",
    retours_frequents: "Retours fréquents : {retours} retours sur {relachees} relâchées{delai}.",
    vague_eteinte: "Vague éteinte : {aujourdhui} requêtes aujourd'hui contre {pic} au pic.",
    vague_en_cours: "Vague en cours : {aujourdhui} requêtes aujourd'hui, {facteur} fois la médiane des jours précédents."
  };
  function phrase(l) {
    var pm = l && l.params;
    if (loc() === "fr-FR") return l ? l.texte : "";   // la box écrit déjà en français
    if (!pm || typeof pm !== "object" || !Object.prototype.hasOwnProperty.call(LECTURES, l.code)) return l ? l.texte : "";
    var v = {};
    Object.keys(pm).forEach(function (k) { v[k] = nombre(pm[k]) && k !== "facteur" ? nb(pm[k]) : String(pm[k]); });
    if (nombre(pm.facteur)) v.facteur = pm.facteur.toLocaleString(loc());
    if (nombre(pm.ua)) v.ua = nb(pm.ua) + (pm.plus ? "+" : "");
    v.delai = nombre(pm.delai_s) ? T("profil.lecture.delai", ", délai médian {d}", { d: duree(pm.delai_s) }) : "";
    return T("profil.lecture." + l.code, LECTURES[l.code], v);
  }
  // Couches de ruptures : libellé par identifiant (#4427) ; alertes:<catégorie> et vhost:<site> gardent la valeur brute.
  var COUCHES = { bans_poses: "Bans posés", bannies_neuves: "Adresses bannies neuves", adresses_neuves: "Adresses neuves",
    blocs24_neufs: "Réseaux /24 neufs", asn_neufs: "Opérateurs (ASN) neufs", ndpi_hors_http: "Sources nDPI hors HTTP neuves",
    ndpi_outil: "Sources « outil probable » neuves (indice)" };
  function libelleCouche(c) {
    var id = typeof c.id === "string" ? c.id : "";
    if (Object.prototype.hasOwnProperty.call(COUCHES, id)) return T("profil.couche." + id, COUCHES[id]);
    if (id.indexOf("alertes:") === 0) return T("profil.couche.alertes", "Alertes {x}", { x: id.slice(8).replace(/_/g, " ") });
    if (id.indexOf("vhost:") === 0) return T("profil.couche.vhost", "Alertes sur {x}", { x: id.slice(6) });
    return c.libelle;
  }
  var FAMILLES_FR = { collecte: "Collecte", messagerie: "Mots de passe sur la messagerie", acces_distant: "Balayage des leurres de service",
    balayage_web: "Balayage des sites web", autre: "Autre activité" };
  function famille(f) { return Object.prototype.hasOwnProperty.call(FAMILLES_FR, f) ? T("reperes.famille." + f, FAMILLES_FR[f]) : (f || ""); }
  function hx(doc, tag, cls, txt, titre) {
    var e = doc.createElement(tag);
    if (cls) e.className = cls;
    if (txt != null) e.textContent = String(txt);
    if (titre) e.title = titre;
    return e;
  }
  function vide(e) { while (e.firstChild) e.removeChild(e.firstChild); return e; }

  // Mini-histogramme : une barre par valeur, hauteur relative au maximum ; aucune valeur → rien.
  function histo(doc, valeurs, titre) {
    var v = (valeurs || []).map(function (x) { return nombre(x) ? x : 0; });
    var s = doc.createElementNS(NS, "svg"), max = Math.max.apply(null, v.concat([1])), n = v.length || 1;
    s.setAttribute("viewBox", "0 0 " + (n * 6) + " 24");
    s.setAttribute("class", "prhisto");
    s.setAttribute("role", "img");
    s.setAttribute("aria-label", titre);
    v.forEach(function (x, i) {
      var h = Math.max(x ? 1.5 : 0.5, 22 * x / max), r = doc.createElementNS(NS, "rect");
      r.setAttribute("x", String(i * 6 + 0.5)); r.setAttribute("y", String(24 - h));
      r.setAttribute("width", "5"); r.setAttribute("height", String(h));
      var t = doc.createElementNS(NS, "title"); t.textContent = nb(x); r.appendChild(t);
      s.appendChild(r);
    });
    return s;
  }

  function barresParts(doc, titre, items) {
    var d = hx(doc, "div", "prparts");
    d.appendChild(hx(doc, "h4", null, titre));
    if (!items || !items.length) { d.appendChild(hx(doc, "span", "popnr", "—")); return d; }
    items.slice(0, 4).forEach(function (it) {
      var l = hx(doc, "div", "prl"), b = hx(doc, "span", "prb");
      l.appendChild(hx(doc, "span", "prk", it[0]));
      b.appendChild(hx(doc, "span")).style.width = Math.max(0, Math.min(100, Number(it[1]) || 0)) + "%";
      l.appendChild(b);
      l.appendChild(hx(doc, "span", "prv", (nombre(it[1]) ? Math.round(it[1]).toLocaleString(loc()) : "—") + " %"));
      d.appendChild(l);
    });
    return d;
  }

  function carteProfil(doc, p) {
    var a = hx(doc, "article", "popc prc"), h = hx(doc, "header");
    h.appendChild(hx(doc, "h3", null, (p.nom_cible || famille(p.famille) || T("profil.population", "population")) + " · " + famille(p.famille)));
    h.appendChild(histo(doc, p.serie, T("profil.histo.requetes", "Requêtes par jour, 7 derniers jours")));
    a.appendChild(h);
    var ul = hx(doc, "ul", "prlect");
    (p.lecture || []).forEach(function (l) { ul.appendChild(hx(doc, "li", null, phrase(l))); });
    if (!ul.firstChild) ul.appendChild(hx(doc, "li", "popnr", T("profil.lecture.aucune", "Aucune règle ne s'applique : volume ou contraste insuffisant.")));
    a.appendChild(ul);
    var pr = p.profil;
    if (pr) {
      var g = hx(doc, "div", "prgrille");
      g.appendChild(barresParts(doc, T("profil.parts.pages", "Pages"), pr.pages));
      g.appendChild(barresParts(doc, T("profil.parts.vhosts", "Vhosts"), pr.vhosts));
      g.appendChild(barresParts(doc, T("profil.parts.methodes", "Méthodes"), pr.methodes));
      a.appendChild(g);
      var ua = hx(doc, "p", "popcible");
      ua.textContent = T("profil.ua_premier", "Premier user-agent ({p} % de {r} requêtes, {d} distincts) : {ua}", { p: nb(pr.ua_premier_part),
        r: nb(pr.requetes), d: nb(pr.ua_distincts) + (pr.ua_plafond ? "+" : ""), ua: pr.ua_premier || "—" });
      a.appendChild(ua);
    }
    var nd = p.ndpi;                                   // #4014 : couche nDPI, parts seulement (aucune adresse), indice
    if (nd && nd.adresses_vues) {
      var gn = hx(doc, "div", "prgrille");
      gn.appendChild(barresParts(doc, T("profil.ndpi.hors_http", "Hors HTTP (nDPI)"), nd.services_hors_http));
      gn.appendChild(barresParts(doc, T("profil.ndpi.risques", "Risques nDPI"), nd.risques));
      gn.appendChild(barresParts(doc, T("profil.ndpi.empreintes", "Empreintes TLS (forme)"), (nd.empreintes || []).map(function (e) { return [e[0] + (e[2] ? " · " + e[2] : ""), e[1]]; })));
      a.appendChild(gn);
      a.appendChild(hx(doc, "p", "poprep", T("profil.ndpi.parts", "Vues par nDPI : {v} % des adresses · hors HTTP : {h} % · outil probable : {o} % (indice, jamais motif de ban)",
        { v: nb(nd.part_vues), h: nb(nd.part_hors_http), o: nb(nd.part_outil_probable) })));
    }
    var r = p.retours;
    if (r) a.appendChild(hx(doc, "p", "poprep", T("profil.retours", "Relâchées : {r} · revenues : {v}", { r: nb(r.relachees), v: nb(r.retours) })
      + (nombre(r.delai_median_s) ? T("profil.retours.delai", " · délai médian {n} h", { n: nb(r.delai_median_s / 3600) }) : "")));
    return a;
  }

  function cellule(doc, f, nom) {
    var td = hx(doc, "td", "n");
    if (!f) { td.textContent = "—"; return td; }
    var t = nombre(f.mediane) ? T("profil.cellule.mediane", "{nom} : {c} contre une médiane de {m} sur {f} fenêtres précédentes", { nom: nom, c: nb(f.courant), m: nb(f.mediane), f: f.fenetres })
      : T("profil.cellule", "{nom} : {c}", { nom: nom, c: nb(f.courant) });
    if (f.sens === "hausse") { td.className = "n prh"; td.textContent = "↑ ×" + f.facteur; }
    else if (f.sens === "baisse") { td.className = "n prba"; td.textContent = "↓ ÷" + f.facteur; }
    else if (f.sens === "insuffisant") { td.className = "n popnr"; td.textContent = "…"; t += " " + T("profil.cellule.insuffisant", "(historique insuffisant)"); }
    else td.textContent = nb(f.courant);
    td.title = t;
    return td;
  }

  function tableRuptures(doc, zone, ru) {
    vide(zone);
    if (!ru || !Array.isArray(ru.couches)) { zone.appendChild(hx(doc, "span", "popnr", T("profil.ruptures.aucune", "Ruptures non mesurées."))); return; }
    var tab = hx(doc, "table", "prtab"), th = hx(doc, "tr");
    [T("profil.ruptures.couche", "Couche"), T("profil.ruptures.7j", "7 jours")].concat(FENETRES).concat([T("profil.ruptures.double", "Double lecture")]).forEach(function (x) { th.appendChild(hx(doc, "th", null, x)); });
    tab.appendChild(hx(doc, "thead")).appendChild(th);
    var tb = hx(doc, "tbody");
    ru.couches.forEach(function (c) {
      var tr = hx(doc, "tr");
      tr.appendChild(hx(doc, "td", "o", libelleCouche(c), T("profil.ruptures.source", "source : {s}", { s: c.source })));
      var h = hx(doc, "td");
      h.appendChild(histo(doc, c.jours, T("profil.histo.totaux", "Totaux sur 24 h, 7 derniers jours")));
      tr.appendChild(h);
      FENETRES.forEach(function (n) { tr.appendChild(cellule(doc, c.fenetres && c.fenetres[n], n)); });
      var d = hx(doc, "td");
      if (c.double) {
        var v = c.double.valeurs || {}, k = v["1j"] ? "1j" : Object.keys(v)[0];
        var txt = k ? nb(v[k].a) + " / " + nb(v[k].b) + " (" + k + ")" : "—";
        d.appendChild(hx(doc, "span", c.double.ecart ? "puce prec" : "puce", (c.double.ecart ? T("profil.ruptures.ecart", "écart") + " " : "") + txt,
          T("profil.ruptures.double.aide", "{a} / {b} sur les fenêtres couvertes par les deux sources", { a: c.source, b: c.double.source_b })));
      } else d.textContent = "—";
      tr.appendChild(d);
      tb.appendChild(tr);
    });
    tab.appendChild(tb);
    zone.appendChild(tab);
    zone.appendChild(hx(doc, "p", "poprep", T("profil.ruptures.note", "Fenêtre courante comparée à la médiane des fenêtres précédentes de même longueur ; ↑/↓ au-delà d'un facteur {f} et d'un volume minimal. « … » : historique insuffisant. {r} rupture(s), {e} écart(s) de double lecture.",
      { f: nombre(ru.facteur) ? ru.facteur.toLocaleString(loc()) : "—", r: nb(ru.signalees), e: nb(ru.ecarts) })
      + (ru.bans_lisibles ? "" : " " + T("profil.ruptures.bans_absents", "bans.jsonl non lu : couches de bans absentes."))));
  }

  function rendre(doc, zoneProfils, zoneRuptures, releve) {
    vide(zoneProfils);
    if (!releve || releve.disponible === false || !Array.isArray(releve.populations)) {
      zoneProfils.appendChild(hx(doc, "span", "popnr", T("profil.indisponible", "Relevé indisponible.")));
      tableRuptures(doc, zoneRuptures, null);
      return;
    }
    var pops = releve.populations.filter(function (p) { return p && Array.isArray(p.lecture) && p.lecture.length; })
      .sort(function (a, b) { return (b.adresses || 0) - (a.adresses || 0); }).slice(0, MAX_PROFILS);
    if (!pops.length) zoneProfils.appendChild(hx(doc, "span", "popnr", T("profil.aucun", "Aucun profil qualifié par les règles.")));
    pops.forEach(function (p) { zoneProfils.appendChild(carteProfil(doc, p)); });
    tableRuptures(doc, zoneRuptures, releve.ruptures);
    if (releve.ndpi === "indisponible") zoneRuptures.appendChild(hx(doc, "p", "poprep",
      T("profil.ndpi.indisponible", "nDPI indisponible (relevé absent, illisible ou périmé) : populations calculées sans la couche nDPI.")));
  }

  w.SbxProfil = { rendre: rendre };
})(window);
