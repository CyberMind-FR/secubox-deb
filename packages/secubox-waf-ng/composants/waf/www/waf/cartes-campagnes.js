// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.
// Cartes et synthèse des populations d'attaquants (#3919), relevé GET /api/v1/waf/populations. Script classique : pose
// window.SbxCartes, aucune lecture réseau, aucun style (chaque page porte le sien), document et zone reçus en argument.
// Copie identique dans secubox-waf-ng (www/waf) et secubox-soc (www/soc) ; repères de reperes.js.
// Cibles (en-têtes Host d'attaquants) et opérateurs (GeoLite) sont des données hostiles : TOUT passe par textContent.
// Classe, famille ou état inconnus : « inconnu » / « autre » / rien. La classe d'un réseau vient du seul relevé, jamais
// du nom de l'opérateur. Une mesure absente s'écrit « — » : jamais un zéro inventé.
(function (w) {
  "use strict";

  var NS = "http://www.w3.org/2000/svg", MAX_CARTES = 6, MAX_LIGNES = 4;
  var MANQUES = { journal: "journal du WAF", authwatch: "échecs de messagerie", profileur: "profileur de campagnes", rotation: "détecteur de rotation" };
  var BASES = { base_asn: "base des opérateurs", base_pays: "base des pays" };
  function tRotation() { return T("cartes.rotation.critere", "50 adresses ou plus, dont 80 % ou plus à trois tentatives ou moins"); }
  function tPivot() { return T("cartes.rotation.pivot", "une même cible pour la moitié des tentatives au moins"); }
  function tDetecteur() { return T("cartes.rotation.detecteur", "campagne à rotation établie par le détecteur de sbxwaf"); }
  // Libellés des repères (reperes.js, copie partagée laissée intacte) : réécrits ici dans la langue de la page, à partir
  // du français d'origine gardé à part ; la clé de catalogue suit la clé technique (classe, famille, état).
  var REPERES_FR = null;
  function traduire(R) {
    if (!R) return;
    var tables = { classe: R.CLASSES, famille: R.FAMILLES, etat: R.ETATS };
    if (!REPERES_FR) {
      REPERES_FR = {};
      Object.keys(tables).forEach(function (g) { var t = tables[g] || {}; Object.keys(t).forEach(function (k) { REPERES_FR[g + "." + k] = t[k][1]; }); });
    }
    Object.keys(tables).forEach(function (g) {
      var t = tables[g] || {};
      Object.keys(t).forEach(function (k) { if (possede(REPERES_FR, g + "." + k)) t[k][1] = T("reperes." + g + "." + k, REPERES_FR[g + "." + k]); });
    });
  }

  // #4427 : textes par clés du catalogue de la page (sbxI18n, module waf ou soc), français en repli ; nombres et dates
  // dans la langue de la page. Les identifiants techniques et les noms d'hôtes ne sont jamais traduits.
  function T(k, fr, v) { return w.sbxI18n ? w.sbxI18n.T(k, fr, v) : fr.replace(/\{(\w+)\}/g, function (m, x) { return v && x in v ? v[x] : m; }); }
  function loc() { return (w.sbxI18n && w.sbxI18n.langue && w.sbxI18n.langue()) || "fr-FR"; }
  function nombre(v) { return typeof v === "number" && isFinite(v); }
  function nb(v) { return nombre(v) ? Math.round(v).toLocaleString(loc()) : "—"; }
  function pct(v) { return nombre(v) ? Math.round(v) + " %" : "— %"; }
  function possede(table, cle) { return typeof cle === "string" && Object.prototype.hasOwnProperty.call(table, cle); }
  function cleOu(table, cle, defaut) { return possede(table, cle) ? cle : defaut; }
  function objet(v) { return !!v && typeof v === "object"; }
  function liste(v) { return Array.isArray(v) ? v : []; }
  function vider(zone) { while (zone.firstChild) zone.removeChild(zone.firstChild); zone.textContent = ""; zone.sbxAge = null; }
  function el(doc, tag, cls, texte) {
    var e = doc.createElement(tag);
    if (cls) e.className = cls;
    if (texte != null) e.textContent = String(texte);
    return e;
  }
  function svgEl(doc, tag, attrs) {
    var e = doc.createElementNS(NS, tag);
    Object.keys(attrs).forEach(function (k) { e.setAttribute(k, String(attrs[k])); });
    return e;
  }
  function puce(doc, R, repere, suffixe, cls, titre) {
    var p = R.puce(doc, repere, suffixe);
    if (cls) p.className = "puce " + cls;
    if (titre) p.title = titre;
    return p;
  }
  function disponible(r) { return objet(r) && r.disponible !== false && Array.isArray(r.populations); }
  function quand(r) {
    return nombre(r.genere_le) ? new Date(r.genere_le * 1000).toLocaleString(loc(), { day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit" }) : null;
  }
  // L'âge, seule partie réécrite à chaque lecture (majAge) sans refermer un détail ouvert. Une passe toutes les 30 minutes :
  // 30 à 40 min d'âge est normal, aucun seuil d'alerte ici.
  function texteAge(r) {
    var q = quand(r), a = r.age_s;
    if (!q) return "";
    var age = nombre(a) && a >= 0 ? (a < 5400 ? T("cartes.age.min", "il y a {n} min", { n: Math.max(1, Math.round(a / 60)) }) : T("cartes.age.h", "il y a {n} h", { n: Math.round(a / 3600) })) : "";
    return age ? T("cartes.age.texte_age", "Relevé du {date} ({age}), refait toutes les 30 minutes.", { date: q, age: age })
      : T("cartes.age.texte", "Relevé du {date}, refait toutes les 30 minutes.", { date: q });
  }
  function poseAge(doc, zone, r) { zone.sbxAge = el(doc, "p", "popnr popage", texteAge(r)); zone.appendChild(zone.sbxAge); }
  function majAge(zone, r) { if (zone.sbxAge && disponible(r)) zone.sbxAge.textContent = texteAge(r); }
  function noms(table, cles, pre) { return cles.filter(function (c) { return possede(table, c); }).map(function (c) { return T(pre + c, table[c]); }).join(", "); }

  // Empreinte d'un relevé, sans son âge : la page ne redessine (et ne referme un détail ouvert) que s'il a changé.
  function cle(r) {
    if (!disponible(r)) return "indisponible";
    return JSON.stringify([r.genere_le, r.complet, r.manques, r.populations, r.recouvrement]);
  }
  function dernierJour(p) { var s = liste(p.serie), v = s[s.length - 1]; return nombre(v) ? v : 0; }
  function triees(r) { return r.populations.filter(objet).sort(function (a, b) { return dernierJour(b) - dernierJour(a); }); }
  function cibles(p) { return liste(p.cibles).slice(0, 3).map(String); }
  // Même règle que nomCarte (reperes.js) : libellé de famille, puis la première cible sans .secubox.in (sauf messagerie).
  function titre(R, p) {
    var f = cleOu(R.FAMILLES, p.famille, "autre"), c = cibles(p), lib = R.FAMILLES[f][1], prem = f !== "messagerie" && c.length ? c[0].replace(/\.secubox\.in$/, "") : "";
    return R.FAMILLES[f][0] + " " + (prem ? T("cartes.titre", "{famille} : {cible}", { famille: lib, cible: prem }) : lib);
  }

  // Le pivot n'est vérifié que pour une population de famille ; une campagne du détecteur a ses propres critères.
  function titreRotation(p) {
    var id = typeof p.id === "string" ? p.id : "";
    if (id.indexOf("rotation:") === 0) return tDetecteur();
    return id.indexOf("famille:") === 0 ? T("cartes.rotation.et_pivot", "{critere}, et {pivot}", { critere: tRotation(), pivot: tPivot() }) : tRotation();
  }
  function etats(doc, R, p, zone) {
    if (p.rotation === true) zone.appendChild(puce(doc, R, R.ETATS.rotation, "", "etat rot", titreRotation(p)));
    var e = cleOu(R.ETATS, p.etat, null);
    if (e === "bannie") zone.appendChild(puce(doc, R, R.ETATS.bannie, "", "etat ban", T("cartes.etat.bannie.aide", "{b} adresses bannies sur {a} actives dans les dernières 24 h, {s} sur 7 jours", { b: nb(p.bannies_24h), a: nb(p.actives_24h), s: nb(p.bans) })));
    else if (e === "observee") zone.appendChild(puce(doc, R, R.ETATS.observee, "", "etat obs", T("cartes.etat.observee.aide", "active dans les dernières 24 h, moins de la moitié de ses adresses bannies")));
    else if (e === "inactive") zone.appendChild(puce(doc, R, R.ETATS.inactive, "", "etat ina", T("cartes.etat.inactive.aide", "aucune activité depuis plus de 24 h")));
    return zone;
  }
  // [[classe connue, %]] par part décroissante ; une clé inconnue compte pour « inconnu ».
  function classes(R, src) {
    var acc = {}, ordre = [];
    Object.keys(objet(src) ? src : {}).forEach(function (k) {
      var v = src[k];
      if (!nombre(v) || v <= 0) return;
      var c = cleOu(R.CLASSES, k, "inconnu");
      if (!possede(acc, c)) { acc[c] = 0; ordre.push(c); }
      acc[c] += v;
    });
    return ordre.map(function (c) { return [c, acc[c]]; }).sort(function (a, b) { return b[1] - a[1]; });
  }
  // 7 barres J-6 → J, une bulle datée par barre. Un jour non mesuré n'a pas de barre ; aucune série : pas de graphique.
  function serie(doc, valeurs, genere) {
    var s = liste(valeurs).slice(-7).map(function (v) { return nombre(v) && v >= 0 ? v : null; });
    if (!s.some(function (v) { return v !== null; })) return null;
    while (s.length < 7) s.unshift(null);
    var mx = Math.max.apply(null, s.map(function (v) { return v || 0; })) || 1, fin = nombre(genere) ? genere * 1000 : null;
    var g = svgEl(doc, "svg", { "class": "popserie", viewBox: "0 0 74 32", role: "img", "aria-label": T("cartes.serie.aria", "7 jours : {v}", { v: s.map(nb).join(", ") }) });
    s.forEach(function (v, i) {
      if (v === null) return;
      var h = v ? Math.max(2, v / mx * 30) : 1;
      var b = svgEl(doc, "rect", { x: i * 11, y: (32 - h).toFixed(1), width: 8, height: h.toFixed(1), rx: 1.5 });
      var j = fin === null ? "J-" + (6 - i) : new Date(fin - (6 - i) * 86400000).toLocaleDateString(loc(), { day: "2-digit", month: "2-digit" });
      var t = svgEl(doc, "title", {});
      t.textContent = v > 1 ? T("cartes.serie.evts", "{j} : {n} événements", { j: j, n: nb(v) }) : T("cartes.serie.evt", "{j} : {n} événement", { j: j, n: nb(v) });
      b.appendChild(t); g.appendChild(b);
    });
    return g;
  }
  function reseaux(doc, R, top) {
    var d = el(doc, "details"), w2 = el(doc, "div", "popdet"), t = el(doc, "table"), th = el(doc, "thead"), tr = el(doc, "tr"), tb = el(doc, "tbody");
    d.appendChild(el(doc, "summary", "", top.length === 1 ? T("cartes.reseaux.un", "Détail : le premier réseau") : T("cartes.reseaux.n", "Détail : {n} premiers réseaux", { n: top.length })));
    [T("cartes.reseaux.type", "Type"), "AS", T("cartes.reseaux.operateur", "Opérateur"), T("cartes.reseaux.adresses", "Adresses")].forEach(function (x, i) { tr.appendChild(el(doc, "th", i === 3 ? "n" : "", x)); });
    th.appendChild(tr); t.appendChild(th);
    top.forEach(function (x) {
      var l = el(doc, "tr"), c = R.CLASSES[cleOu(R.CLASSES, x.classe, "inconnu")];
      l.appendChild(el(doc, "td", "", c[0] + " " + c[1]));
      l.appendChild(el(doc, "td", "", nombre(x.asn) ? "AS" + Math.round(x.asn) : "—"));
      l.appendChild(el(doc, "td", "o", typeof x.org === "string" && x.org ? x.org : "—"));
      l.appendChild(el(doc, "td", "n", nb(x.adresses)));
      tb.appendChild(l);
    });
    t.appendChild(tb); w2.appendChild(t); d.appendChild(w2);
    return d;
  }
  // #4388 : les premières tentatives de la population (relevé : `premieres`, `premieres_etat`), ordre chronologique.
  // Aucune adresse dans le relevé : réseau (AS, opérateur) et pays seulement. Hors rétention : un message, aucune ligne.
  function premEtat(e) {
    if (e === "hors_retention") return T("campagnes.prem.hors_retention", "Premières tentatives hors de la rétention : la population était déjà active au début des journaux conservés (7 jours).");
    if (e === "aucune") return T("campagnes.prem.aucune", "Aucune tentative au journal : campagne établie par le détecteur.");
    return T("campagnes.prem.indisponible", "Premières tentatives non relevées.");
  }
  function premieres(doc, R, p) {
    var etat = p.premieres_etat, l = liste(p.premieres).filter(objet).slice(0, 10);
    if (typeof etat !== "string") return null;              // relevé antérieur : rien
    var d = el(doc, "details", "popprem");
    d.open = etat === "ok" && l.length > 0;
    d.appendChild(el(doc, "summary", "", "🕒 " + (etat === "ok" && l.length ? T("campagnes.prem.titre_n", "Premières tentatives ({n})", { n: l.length }) : T("campagnes.prem.titre", "Premières tentatives"))));
    if (etat !== "ok" || !l.length) { d.appendChild(el(doc, "p", "popnr", premEtat(etat))); return d; }
    var w2 = el(doc, "div", "popdet"), t = el(doc, "table"), th = el(doc, "thead"), tr = el(doc, "tr"), tb = el(doc, "tbody");
    [T("campagnes.prem.date", "Date"), T("campagnes.prem.reseau", "Réseau"), T("campagnes.prem.cible", "Cible"), T("campagnes.prem.requete", "Requête"),
      T("campagnes.prem.categorie", "Catégorie"), T("campagnes.prem.action", "Action")].forEach(function (x) { tr.appendChild(el(doc, "th", "", x)); });
    th.appendChild(tr); t.appendChild(th);
    l.forEach(function (x) {
      var r = el(doc, "tr"), k = typeof x.pays === "string" && /^[A-Z]{2}$/.test(x.pays) ? x.pays : "";
      r.appendChild(el(doc, "td", "", nombre(x.t) ? new Date(x.t * 1000).toLocaleString(loc(), { day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit" }) : "—"));
      r.appendChild(el(doc, "td", "o", (k ? R.drapeau(k) + " " + k + " · " : "") + (nombre(x.asn) ? "AS" + Math.round(x.asn) : "—") + (typeof x.org === "string" && x.org ? " " + x.org : "")));
      r.appendChild(el(doc, "td", "o", typeof x.cible === "string" && x.cible ? x.cible.replace(/\.secubox\.in$/, "") : "—"));
      r.appendChild(el(doc, "td", "o", ((typeof x.methode === "string" ? x.methode + " " : "") + (typeof x.chemin === "string" ? x.chemin : "")).trim() || "—"));
      r.appendChild(el(doc, "td", "o", typeof x.categorie === "string" && x.categorie ? x.categorie : "—"));
      r.appendChild(el(doc, "td", "", typeof x.action === "string" && x.action ? x.action : "—"));
      tb.appendChild(r);
    });
    t.appendChild(tb); w2.appendChild(t); d.appendChild(w2);
    return d;
  }
  function carte(doc, R, p, genere) {
    var a = el(doc, "article", "popc"), h = el(doc, "header"), cb = cibles(p), fam = cleOu(R.FAMILLES, p.famille, "autre");
    h.appendChild(el(doc, "h3", "", titre(R, p)));
    h.appendChild(etats(doc, R, p, el(doc, "div", "popl")));
    a.appendChild(h);
    var c = el(doc, "p", "popchif");
    c.appendChild(el(doc, "b", "", nb(p.adresses))); c.appendChild(el(doc, "span", "", " " + T("cartes.chif.adresses", "adresses") + " · "));
    c.appendChild(el(doc, "b", "", nb(p.reseaux))); c.appendChild(el(doc, "span", "", " " + T("cartes.chif.reseaux", "réseaux") + " · "));
    c.appendChild(el(doc, "b", "", pct(p.une))); c.appendChild(el(doc, "span", "", " " + T("cartes.chif.une", "n'essaient qu'une fois · {p} trois fois ou moins", { p: pct(p.le3) })));
    a.appendChild(c);
    var cl = classes(R, p.classes), b = el(doc, "div", "popbarre"), lc = el(doc, "div", "popl");
    b.setAttribute("aria-hidden", "true");
    cl.forEach(function (x) {   // x[0] : clé connue de reperes.js, jamais une valeur du relevé
      var g = el(doc, "span", "c-" + x[0]);
      g.style.width = Math.min(100, x[1]) + "%"; g.title = R.CLASSES[x[0]][1] + " " + pct(x[1]);
      b.appendChild(g); lc.appendChild(puce(doc, R, R.CLASSES[x[0]], pct(x[1])));
    });
    if (cl.length) { a.appendChild(b); a.appendChild(lc); } else a.appendChild(el(doc, "span", "popnr", T("cartes.classes.aucune", "types de réseau non relevés")));
    var pays = liste(p.pays_top).filter(Array.isArray).slice(0, 3);
    if (pays.length) {
      var lp = el(doc, "div", "popl");
      pays.forEach(function (x) {
        var k = typeof x[0] === "string" && /^[A-Za-z]{2}$/.test(x[0]) ? x[0].toUpperCase() : "??";
        lp.appendChild(puce(doc, R, [R.drapeau(k), k], pct(x[1]), "", T("cartes.pays.aide", "part des adresses")));
      });
      a.appendChild(lp);
    }
    var pied = el(doc, "div", "poppied"), txt, g7 = serie(doc, p.serie, genere);
    if (!cb.length) txt = T("cartes.cible.aucune", "Cible : non relevée");
    else if (fam === "messagerie") txt = T("cartes.cible.comptes", "Comptes visés : {c} (masqués)", { c: cb.join(", ") });
    else txt = T("cartes.cible", "Cible : {c}", { c: cb.map(function (x) { return x.replace(/\.secubox\.in$/, ""); }).join(", ") });
    pied.appendChild(el(doc, "span", "popcible", txt));
    if (g7) pied.appendChild(g7);
    a.appendChild(pied);
    // #4427 : le volet des premières tentatives passe AVANT le détail des réseaux, repérable (🕒), ouvert quand il a des lignes.
    var pr = premieres(doc, R, p);
    if (pr) a.appendChild(pr);
    var top = liste(p.reseaux_top).filter(objet).slice(0, 5);
    if (top.length) a.appendChild(reseaux(doc, R, top));
    return a;
  }
  // « Relevé partiel (date) » et ses sources manquantes ; bases réseau absentes : relevé complet, types incomplets.
  function reserve(doc, r, court) {
    var q = quand(r), m = liste(r.manques), src = noms(MANQUES, m, "cartes.manque."), bases = noms(BASES, m, "cartes.base.");
    if (r.complet === false) {
      var d = q || T("cartes.partiel.date_inconnue", "date inconnue");
      if (court) return el(doc, "p", "poppartiel", T("cartes.partiel.court", "Relevé partiel ({d})", { d: d }));
      return el(doc, "p", "poppartiel", src ? T("cartes.partiel.sources", "Relevé partiel ({d}) : sources manquantes : {s}. Les chiffres sont incomplets.", { d: d, s: src })
        : T("cartes.partiel.une", "Relevé partiel ({d}) : une source manquait. Les chiffres sont incomplets.", { d: d }));
    }
    return bases && !court ? el(doc, "p", "poppartiel", T("cartes.partiel.bases", "Types de réseau ou pays incomplets : {b} absente.", { b: bases })) : null;
  }

  // La section complète de /waf/campagnes.html : une carte par population, 6 visibles, le reste replié.
  function populations(doc, R, zone, r) {
    vider(zone); traduire(R);
    if (!disponible(r)) { zone.appendChild(el(doc, "span", "popnr", T("cartes.indisponible", "Relevé indisponible"))); return; }
    var av = reserve(doc, r, false), pops = triees(r), E = R.ETATS;
    if (av) zone.appendChild(av);
    if (!pops.length) zone.appendChild(el(doc, "span", "popnr", T("cartes.aucune_population", "aucune population dans le relevé")));
    pops.slice(0, MAX_CARTES).forEach(function (p) { zone.appendChild(carte(doc, R, p, r.genere_le)); });
    if (pops.length > MAX_CARTES) {
      var d = el(doc, "details", "popautres");
      d.appendChild(el(doc, "summary", "", T("cartes.autres", "Autres populations ({n})", { n: pops.length - MAX_CARTES })));
      pops.slice(MAX_CARTES).forEach(function (p) { d.appendChild(carte(doc, R, p, r.genere_le)); });
      zone.appendChild(d);
    }
    var rec = r.recouvrement, t = T("cartes.recouvrement.aucun", "Recouvrement entre populations : non relevé.");
    if (objet(rec) && nombre(rec.adresses_communes) && nombre(rec.adresses_total)) {
      var vr = { c: nb(rec.adresses_communes), t: nb(rec.adresses_total) };
      if (rec.adresses_total > 0 && rec.adresses_communes * 100 < rec.adresses_total) t = T("cartes.recouvrement.distincts", "Recouvrement entre populations : {c} adresses communes sur {t} — moins de 1 % : ce sont des acteurs distincts.", vr);
      else if (rec.adresses_total > 0) { vr.p = pct(Math.max(1, rec.adresses_communes * 100 / rec.adresses_total)); t = T("cartes.recouvrement.partage", "Recouvrement entre populations : {c} adresses communes sur {t} — {p} : certaines adresses participent à plusieurs populations.", vr); }
      else t = T("cartes.recouvrement.n", "Recouvrement entre populations : {c} adresses communes sur {t}.", vr);
    }
    zone.appendChild(el(doc, "p", "poprec", t));
    zone.appendChild(el(doc, "p", "poprep", T("cartes.reperes", "Repères : {classes} — {rot} rotation : {critere} (population d'une famille : et {pivot}) · {ban} bannie : la moitié au moins des adresses actives depuis 24 h bannies · {obs} observée : active, moins de la moitié bannie · {ina} inactive : rien depuis 24 h.", {
      classes: Object.keys(R.CLASSES).map(function (k) { return R.CLASSES[k][0] + " " + R.CLASSES[k][1]; }).join(" · "),
      rot: E.rotation[0], critere: tRotation(), pivot: tPivot(), ban: E.bannie[0], obs: E.observee[0], ina: E.inactive[0] })));
    poseAge(doc, zone, r);
  }

  // La synthèse du SOC : une ligne par campagne en cours (4 au plus), sans carte (#3922 : le détail est dans le WAF).
  function synthese(doc, R, zone, r, max) {
    vider(zone); traduire(R);
    if (!disponible(r)) { zone.appendChild(el(doc, "span", "popnr", T("cartes.indisponible", "Relevé indisponible"))); return; }
    var n = nombre(max) ? max : MAX_LIGNES, av = reserve(doc, r, true), reste;
    var pops = triees(r).filter(function (p) { return p.etat !== "inactive"; });
    if (av) zone.appendChild(av);
    if (!pops.length) zone.appendChild(el(doc, "span", "popnr", T("cartes.aucune_active", "Aucune campagne active dans les dernières 24 h")));
    pops.slice(0, n).forEach(function (p) {
      var l = el(doc, "div", "cligne"), g = serie(doc, p.serie, r.genere_le);
      l.appendChild(el(doc, "span", "cnom", titre(R, p)));
      l.appendChild(el(doc, "span", "cadr", T("cartes.n_adresses", "{n} adresses", { n: nb(p.adresses) })));
      l.appendChild(etats(doc, R, p, el(doc, "span", "popl")));
      if (g) l.appendChild(g);
      zone.appendChild(l);
    });
    reste = pops.length - n;
    if (reste > 0) zone.appendChild(el(doc, "span", "popnr", reste > 1 ? T("cartes.reste.n", "et {n} autres", { n: reste }) : T("cartes.reste.un", "et {n} autre", { n: reste })));
    poseAge(doc, zone, r);
  }

  // Relevé de DÉMONSTRATION : hôtes example.test, comptes masqués fictifs, AS de documentation (RFC 5398), aucune adresse.
  function exemple(genere) {
    function res(asn, org, classe, n) { return { asn: asn, org: org, classe: classe, adresses: n }; }
    return { disponible: true, complet: true, genere_le: genere, age_s: 300, recouvrement: { adresses_communes: 7, adresses_total: 5730 }, populations: [
      { id: "rotation:0a1b2c3d", famille: "collecte", cibles: ["git.example.test"], adresses: 1840, reseaux: 41, une: 97, le3: 100, classes: { proxy_loue: 84, hebergeur: 12, inconnu: 4 },
        pays_top: [["US", 52], ["GB", 11], ["CA", 6]], reseaux_top: [res(64496, "Proxy Exemple A", "proxy_loue", 512), res(64497, "Proxy Exemple B", "proxy_loue", 430), res(64498, "Nuage Exemple", "hebergeur", 190), res(64499, "Proxy Exemple C", "proxy_loue", 160), res(64500, "Proxy Exemple D", "proxy_loue", 121)],
        serie: [0, 0, 0, 0, 0, 120, 1730], bans: 1702, rotation: true, etat: "bannie", premieres_etat: "ok",
        premieres: [0, 1, 2, 3].map(function (i) { return { t: genere - 2 * 86400 + i * 7, asn: 64496 + (i % 2), org: i % 2 ? "Proxy Exemple B" : "Proxy Exemple A", pays: "US", cible: "git.example.test", methode: "GET", chemin: "/exemple/" + i, categorie: "aspirateur_ua", gravite: "medium", action: i < 3 ? "detect" : "banned" }; }) },
      { id: "famille:messagerie", famille: "messagerie", cibles: ["adm…", "inf…", "con…"], adresses: 960, reseaux: 312, une: 41, le3: 82, classes: { acces: 61, inconnu: 35, hebergeur: 4 },
        pays_top: [["US", 20], ["CN", 15], ["KR", 9]], reseaux_top: [res(64501, "Fournisseur Exemple", "acces", 140), res(64502, "Opérateur Exemple", "acces", 96), res(64503, "Câble Exemple", "acces", 57)],
        serie: [410, 220, 380, 512, 460, 300, 260], bans: 830, rotation: true, etat: "bannie", premieres_etat: "hors_retention", premieres: [] },
      { id: "famille:acces_distant", famille: "acces_distant", cibles: ["telnet", "rdp", "vnc"], adresses: 2433, reseaux: 481, une: 75, le3: 94, classes: { inconnu: 31, hebergeur: 25, acces: 22, scanner_recherche: 20, proxy_loue: 2 },
        pays_top: [["US", 25], ["GB", 14], ["NL", 9]], reseaux_top: [res(64507, "Sonde Exemple", "scanner_recherche", 399), res(64508, "Accès Exemple", "acces", 169), res(64509, "Nuage Exemple B", "hebergeur", 166)],
        serie: [160, 110, 210, 150, 190, 240, 120], bans: 640, rotation: true, etat: "bannie" },
      { id: "famille:balayage_web", famille: "balayage_web", cibles: ["www.example.test", "radio.example.test"], adresses: 320, reseaux: 44, une: 18, le3: 66, classes: { hebergeur: 70, relais_vie_privee: 14, scanner_recherche: 10, inconnu: 6 },
        pays_top: [["US", 38], ["DE", 9], ["SE", 5]], reseaux_top: [res(64504, "Nuage Exemple C", "hebergeur", 88), res(64505, "Relais Exemple", "relais_vie_privee", 45), res(64506, "Sonde Exemple B", "scanner_recherche", 32)],
        serie: [90, 70, 66, 40, 85, 101, 12], bans: 0, rotation: false, etat: "observee" },
      { id: "famille:autre", famille: "autre", cibles: ["forum.example.test"], adresses: 12, reseaux: 5, une: 50, le3: 83, classes: { hebergeur: 60, cdn: 40 },
        pays_top: [["FR", 40]], reseaux_top: [res(64510, "Nuage Exemple D", "hebergeur", 7)], serie: [22, 9, 3, 1, 0, 0, 0], bans: 3, rotation: false, etat: "inactive" }
    ] };
  }

  w.SbxCartes = { populations: populations, synthese: synthese, cle: cle, majAge: majAge, exemple: exemple };
})(window);
