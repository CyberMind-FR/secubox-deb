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
 *  - Langue, dans l'ordre : PROFIL de l'utilisateur connecté (GET /api/v1/auth/langue, #4337, qui met à jour le cache
 *    `sbx_lang`) > `sbx_lang` > langue PAR DÉFAUT de la box (GET /api/v1/auth/langue/defaut, lecture anonyme, #4386,
 *    cachée dans `sbx_lang_box`) > navigateur > fr-FR. Chaque lecture distante est bornée à 1,5 s.
 *    `choisir()` l'envoie au profil (POST), échec silencieux hors connexion.
 *  - Repli : en-GB → en-US → français ; de-DE, es-ES, it-IT → français. Clé absente : le texte français.
 *  - Jamais traduits : routes, clés JSON, unités, chemins, noms de paquets, clés de configuration.
 *  - Aucune dépendance, aucune requête hors de la box ; si ce fichier manque, la page reste en français.
 *  - Lot G (#4382) : chaque fetch/XHR de MÊME ORIGINE porte `X-SBX-Lang` (langue active, sinon détectée) pour que
 *    l'API ajoute `message` traduit à ses erreurs ; jamais vers une autre origine, jamais si la page l'a déjà posé.
 */
(function (W) {
    'use strict';
    if (W.sbxI18n) return;
    var LANGUES = ['fr-FR', 'en-US', 'en-GB', 'de-DE', 'es-ES', 'it-IT'];
    var REPLI = { 'en-GB': ['en-US'] };   // de-DE, es-ES, it-IT : directement le français (#4335)
    var cat = {}, langue = 'fr-FR', module = null, profilP = null;
    var URL_PROFIL = '/api/v1/auth/langue', URL_DEFAUT = '/api/v1/auth/langue/defaut', DELAI_PROFIL = 1500, defautP = null;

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
        try { var b = exacte(localStorage.getItem('sbx_lang_box')); if (b) return b; } catch (e) { /* stockage indisponible */ }
        var nav = (W.navigator && (W.navigator.languages || [W.navigator.language])) || [];
        for (var i = 0; i < nav.length; i++) { var n = normaliser(nav[i]); if (n) return n; }
        return 'fr-FR';
    }
    // ── Profil côté box (#4337) : la langue du compte connecté l'emporte sur le cache local, qu'elle met à jour.
    function entetes(json) {
        var h = { 'Accept': 'application/json' };
        if (json) h['Content-Type'] = 'application/json';
        try { var t = localStorage.getItem('sbx_token'); if (t) h.Authorization = 'Bearer ' + t; } catch (e) { /* sans jeton : cookie */ }
        return h;
    }
    function borne(p) {
        return Promise.race([p, new Promise(function (ok) { setTimeout(function () { ok(null); }, DELAI_PROFIL); })]);
    }
    function exacte(l) { return LANGUES.indexOf(l) >= 0 ? l : null; }
    function profil() {
        if (profilP) return profilP;
        if (typeof fetch !== 'function') return (profilP = Promise.resolve(null));
        profilP = borne(fetch(URL_PROFIL, { credentials: 'same-origin', cache: 'no-store', headers: entetes(false) })
            .then(function (r) { return r.ok ? r.json() : null; })
            .then(function (d) {
                var l = d && exacte(d.langue);
                if (!l) return null;
                var avant = null;
                try { avant = localStorage.getItem('sbx_lang'); } catch (e) { /* stockage indisponible */ }
                if (avant !== l) {
                    try { localStorage.setItem('sbx_lang', l); } catch (e) { /* cache non gardé */ }
                    try { W.dispatchEvent(new CustomEvent('sbx-langue-profil', { detail: { langue: l, avant: avant } })); } catch (e) { /* navigateur ancien */ }
                }
                return l;
            })
            .catch(function () { return null; }));
        return profilP;
    }
    // ── Langue par défaut de la box (#4386) : lecture anonyme, gardée dans `sbx_lang_box` (lu par detecter, et par la
    // barre latérale au chargement suivant). null : le défaut est retiré, le navigateur décide. Échec : cache inchangé.
    function defautBox() {
        if (defautP) return defautP;
        if (typeof fetch !== 'function') return (defautP = Promise.resolve(null));
        defautP = borne(fetch(URL_DEFAUT, { credentials: 'same-origin', headers: { 'Accept': 'application/json' } })
            .then(function (r) { return r.ok ? r.json() : undefined; })
            .then(function (d) {
                if (!d || typeof d !== 'object' || !('langue' in d)) return null;
                var l = exacte(d.langue);
                try { if (l) localStorage.setItem('sbx_lang_box', l); else localStorage.removeItem('sbx_lang_box'); } catch (e) { /* cache non gardé */ }
                return l;
            })
            .catch(function () { return null; }));
        return defautP;
    }
    function envoyer(l) {
        if (typeof fetch !== 'function') return Promise.resolve(false);
        return borne(fetch(URL_PROFIL, { method: 'POST', credentials: 'same-origin', cache: 'no-store',
                                         headers: entetes(true), body: JSON.stringify({ langue: l }) })
            .then(function (r) { return !!(r && r.ok); })
            .catch(function () { return false; }));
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
        var n = normaliser(l);
        if (n) return chargerEn(n);
        return Promise.all([profil(), defautBox()]).then(function (r) { return chargerEn(r[0] || detecter()); });
    }
    function chargerEn(l) {
        langue = l;
        cat = {};
        if (langue === 'fr-FR') { appliquer(); return Promise.resolve(langue); }
        var mod = module, chaine = (REPLI[langue] || []).slice().reverse().concat([langue]);   // le plus général d'abord, le plus précis gagne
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
        profilP = Promise.resolve(n);
        // Au profil d'abord (attendu, borné à 1,5 s : la page recharge souvent juste après), échec silencieux hors connexion.
        return envoyer(n).then(function () { return module ? charger(module, n) : n; });
    }

    // ── En-tête X-SBX-Lang (#4382) : la langue suit les requêtes de la page vers sa propre box, rien d'autre ne change.
    var ENTETE = 'X-SBX-Lang';
    function langueCourante() { return module ? langue : detecter(); }
    function memeOrigine(u) {
        try { return new URL(String(u), W.location.href).origin === W.location.origin; } catch (e) { return false; }
    }
    if (typeof W.fetch === 'function' && !W.fetch.__sbxLang) {
        var fetchOrig = W.fetch;
        var fetchLang = function (entree, init) {
            try {
                var url = (entree && typeof entree === 'object' && 'url' in entree) ? entree.url : entree;
                if (memeOrigine(url)) {
                    var base = (init && init.headers) || (entree && typeof entree === 'object' && entree.headers) || undefined;
                    var h = new Headers(base);
                    if (!h.has(ENTETE)) {
                        h.set(ENTETE, langueCourante());
                        init = Object.assign({}, init || {}, { headers: h });
                    }
                }
            } catch (e) { /* requête laissée telle quelle */ }
            return fetchOrig.call(W, entree, init);
        };
        fetchLang.__sbxLang = true;
        W.fetch = fetchLang;
    }
    if (W.XMLHttpRequest && W.XMLHttpRequest.prototype && !W.XMLHttpRequest.prototype.__sbxLang) {
        var P = W.XMLHttpRequest.prototype, ouvrir = P.open, envoyerX = P.send, poser = P.setRequestHeader;
        P.open = function (m, u) { this.__sbxMeme = memeOrigine(u); this.__sbxPose = false; return ouvrir.apply(this, arguments); };
        P.setRequestHeader = function (n) { if (String(n).toLowerCase() === 'x-sbx-lang') this.__sbxPose = true; return poser.apply(this, arguments); };
        P.send = function () {
            try { if (this.__sbxMeme && !this.__sbxPose) poser.call(this, ENTETE, langueCourante()); } catch (e) { /* état inattendu */ }
            return envoyerX.apply(this, arguments);
        };
        P.__sbxLang = true;
    }

    W.sbxI18n = { charger: charger, choisir: choisir, appliquer: appliquer, T: T, langues: LANGUES.slice(),
                  langue: function () { return langue; }, normaliser: normaliser, detecter: detecter,
                  catalogue: catalogue, profil: profil, defautBox: defautBox, entete: ENTETE, version: 5 };
    if (!W.T) W.T = T;
})(window);
