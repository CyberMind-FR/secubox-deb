// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

/* ── Traduction des pages (bêta 3, #4332) ─────────────────────────────────────────────────────────────────────────────
 * Un seul mécanisme, léger, partagé par toutes les pages.
 *  - Le FRANÇAIS est la source : il est écrit dans la page elle-même, jamais dans un catalogue.
 *  - Une page appelle `sbxI18n.charger('<module>')`, puis `T('clé', 'texte français', {var: valeur})`.
 *    Les éléments HTML statiques portent `data-i18n="clé"` (texte) ou `data-i18n-attr="title:clé;placeholder:clé2"`.
 *  - Catalogue : /<module>/i18n/<langue>.json, objet plat { "clé": "texte" } ; variables `{nom}`.
 *  - Langue : réglage `sbx_lang` du navigateur, sinon celle du navigateur, sinon fr-FR.
 *  - Repli : en-GB → en-US → français ; de-DE, es-ES, it-IT → français. Clé absente : le texte français.
 *  - Jamais traduits : routes, clés JSON, unités, chemins, noms de paquets, clés de configuration.
 *  - Aucune dépendance, aucune requête hors de la box ; si ce fichier manque, la page reste en français.
 */
(function (W) {
    'use strict';
    if (W.sbxI18n) return;
    var LANGUES = ['fr-FR', 'en-US', 'en-GB', 'de-DE', 'es-ES', 'it-IT'];
    var REPLI = { 'en-GB': ['en-US'] };   // de-DE, es-ES, it-IT : directement le français (#4335)
    var cat = {}, langue = 'fr-FR', module = null;

    function normaliser(l) {
        l = String(l || '').replace('_', '-');
        if (!l) return null;
        for (var i = 0; i < LANGUES.length; i++) if (LANGUES[i].toLowerCase() === l.toLowerCase()) return LANGUES[i];
        var base = l.slice(0, 2).toLowerCase();
        if (base === 'en') return 'en-US';
        for (var j = 0; j < LANGUES.length; j++) if (LANGUES[j].slice(0, 2) === base) return LANGUES[j];
        return null;
    }
    function detecter() {
        try { var g = normaliser(localStorage.getItem('sbx_lang')); if (g) return g; } catch (e) { /* stockage indisponible */ }
        var nav = (W.navigator && (W.navigator.languages || [W.navigator.language])) || [];
        for (var i = 0; i < nav.length; i++) { var n = normaliser(nav[i]); if (n) return n; }
        return 'fr-FR';
    }
    function remplir(texte, vars) {
        if (!vars) return texte;
        return String(texte).replace(/\{(\w+)\}/g, function (m, k) { return Object.prototype.hasOwnProperty.call(vars, k) ? String(vars[k]) : m; });
    }
    function T(cle, francais, vars) {
        var t = Object.prototype.hasOwnProperty.call(cat, cle) ? cat[cle] : francais;
        return remplir(t == null ? cle : t, vars);
    }
    function lireCatalogue(mod, l) {
        return fetch('/' + mod + '/i18n/' + l + '.json', { credentials: 'same-origin', cache: 'no-cache' })
            .then(function (r) { return r.ok ? r.json() : {}; })
            .catch(function () { return {}; });
    }
    function appliquer(racine) {
        racine = racine || document;
        racine.querySelectorAll('[data-i18n]').forEach(function (n) {
            if (!n.hasAttribute('data-i18n-fr')) n.setAttribute('data-i18n-fr', n.textContent);
            n.textContent = T(n.getAttribute('data-i18n'), n.getAttribute('data-i18n-fr'));
        });
        racine.querySelectorAll('[data-i18n-attr]').forEach(function (n) {
            n.getAttribute('data-i18n-attr').split(';').forEach(function (p) {
                var x = p.split(':'), a = (x[0] || '').trim(), k = (x[1] || '').trim();
                if (!a || !k) return;
                var src = 'data-i18n-fr-' + a;
                if (!n.hasAttribute(src)) n.setAttribute(src, n.getAttribute(a) || '');
                n.setAttribute(a, T(k, n.getAttribute(src)));
            });
        });
        document.documentElement.lang = langue.slice(0, 2);
    }
    // Catalogue d'un AUTRE module (la barre latérale, #4335) sans toucher celui de la page : même repli, même lecture.
    function catalogue(mod, l) {
        var lg = normaliser(l) || detecter(), d = {};
        if (lg === 'fr-FR') return Promise.resolve({ langue: lg, cat: d });
        var chaine = (REPLI[lg] || []).slice().reverse().concat([lg]);
        return Promise.all(chaine.map(function (x) { return lireCatalogue(mod, x); })).then(function (cs) {
            cs.forEach(function (c) { for (var k in c) if (Object.prototype.hasOwnProperty.call(c, k) && typeof c[k] === 'string') d[k] = c[k]; });
            return { langue: lg, cat: d };
        });
    }
    function charger(mod, l) {
        module = mod;
        langue = normaliser(l) || detecter();
        cat = {};
        if (langue === 'fr-FR') { appliquer(); return Promise.resolve(langue); }
        var chaine = (REPLI[langue] || []).slice().reverse().concat([langue]);   // le plus général d'abord, le plus précis gagne
        return Promise.all(chaine.map(function (x) { return lireCatalogue(mod, x); })).then(function (cs) {
            cs.forEach(function (c) { for (var k in c) if (Object.prototype.hasOwnProperty.call(c, k) && typeof c[k] === 'string') cat[k] = c[k]; });
            appliquer();
            return langue;
        });
    }
    function choisir(l) {
        var n = normaliser(l) || 'fr-FR';
        try { localStorage.setItem('sbx_lang', n); } catch (e) { /* réglage non gardé : il vaut pour cette page */ }
        try { W.dispatchEvent(new CustomEvent('sbx-langue', { detail: { langue: n } })); } catch (e) { /* navigateur ancien */ }
        return module ? charger(module, n) : Promise.resolve(n);
    }

    W.sbxI18n = { charger: charger, choisir: choisir, appliquer: appliquer, T: T, langues: LANGUES.slice(),
                  langue: function () { return langue; }, normaliser: normaliser, detecter: detecter,
                  catalogue: catalogue, version: 2 };
    if (!W.T) W.T = T;
})(window);
