// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

/* ── Dernier relevé connu (#4194) ──────────────────────────────────────────────────────────────────────────────────────
 * Chaque GET même origine sur /api/ qui réussit est gardé dans CE navigateur (24 h au plus, 64 lectures, 256 Ko chacune).
 * 1. Premier chargement (20 s) : si l'API tarde plus de 350 ms, la page reçoit le dernier relevé, affiché tel quel, sans
 *    flou ni note (#4257) ; dès que toutes les réponses fraîches sont là, la page est relancée par son bouton
 *    d'actualisation et les valeurs changent sans bruit (sans bouton connu, « Actualiser » est proposé).
 * 2. API en panne (réseau, 5xx) : le dernier relevé est rendu, annoncé « API injoignable », au lieu de vider la page
 *    ou d'afficher un faux « hors ligne ».
 * Jamais : autre méthode que GET, autre origine, 401/403 (la session décide), routes d'authentification, de secrets, de
 * clés ou de configuration. `localStorage` peut lever : tout est sous try, la page marche sans.
 */
(function (W) {
    'use strict';
    if (!W.fetch || W.__sbxDernier) return;
    var ORIG = W.fetch.bind(W), DEBUT = Date.now(), FENETRE_MS = 20000, ATTENTE_MS = 350, AGE_MAX_MS = 86400000,
        TAILLE_MAX = 262144, NB_MAX = 64, PREFIXE = 'sbx-dr:', INDEX = 'sbx-dr-index',
        EXCLU = /\/(auth|login|logout|session|token|jeton|secret|secrets|cle|cles|key|keys|vault|coffre|users|config|passwd|password|totp)(\/|$|\?)/i;
    var anciennes = {}, nbAnciennes = 0, relance = false, recus = {};

    function cle(url) {
        try {
            var u = new URL(url, location.href);
            if (u.origin !== location.origin || u.pathname.indexOf('/api/') !== 0 || EXCLU.test(u.pathname)) return null;
            return PREFIXE + u.pathname + u.search;
        } catch (e) { return null; }
    }
    function methodeGet(entree, init) {
        var m = (init && init.method) || (entree && typeof entree === 'object' && entree.method) || 'GET';
        return String(m).toUpperCase() === 'GET';
    }
    function lire(k) {
        try {
            var v = JSON.parse(localStorage.getItem(k) || 'null');
            return v && v.t && Date.now() - v.t < AGE_MAX_MS && typeof v.b === 'string' ? v : null;
        } catch (e) { return null; }
    }
    function garder(k, texte, ct) {
        if (texte.length > TAILLE_MAX) return;
        try {
            var idx = JSON.parse(localStorage.getItem(INDEX) || '{}');
            idx[k] = Date.now();
            var cles = Object.keys(idx).sort(function (a, b) { return idx[a] - idx[b]; });
            while (cles.length > NB_MAX) { var x = cles.shift(); delete idx[x]; localStorage.removeItem(x); }
            localStorage.setItem(k, JSON.stringify({ t: Date.now(), ct: ct || 'application/json', b: texte }));
            localStorage.setItem(INDEX, JSON.stringify(idx));
        } catch (e) {
            try { localStorage.removeItem(INDEX); } catch (e2) { /* stockage indisponible : rien n'est gardé */ }
        }
    }
    function reponse(v) {
        return new Response(v.b, { status: 200, headers: { 'Content-Type': v.ct, 'X-SBX-Dernier-Releve': String(v.t) } });
    }
    function heure(t) { try { return new Date(t).toLocaleTimeString('fr-FR', { hour: '2-digit', minute: '2-digit' }); } catch (e) { return ''; } }

    function styler() {
        if (document.getElementById('sbx-dr-style')) return;
        var s = document.createElement('style');
        s.id = 'sbx-dr-style';
        s.textContent = 'html.sbx-ancien body>*:not(#sbx-dr-note):not(nav):not(.sidebar):not(#sidebar){filter:blur(1.6px) saturate(.7);opacity:.78;transition:filter .3s,opacity .3s}' +
            '#sbx-dr-note{position:fixed;top:8px;left:50%;transform:translateX(-50%);z-index:99999;max-width:calc(100vw - 32px);box-sizing:border-box;' +
            'padding:6px 12px;border:1px solid rgba(255,159,28,.55);border-radius:999px;background:rgba(20,14,4,.92);color:#ffb347;' +
            'font:600 .8rem "IBM Plex Sans",system-ui,sans-serif;display:flex;gap:8px;align-items:center}' +
            '#sbx-dr-note button{font:inherit;color:#06101f;background:#ff9f1c;border:0;border-radius:999px;padding:2px 10px;cursor:pointer}' +
            '@media (prefers-reduced-motion:reduce){html.sbx-ancien body>*{transition:none}}';
        (document.head || document.documentElement).appendChild(s);
    }
    // Traduction (#4335) : par la barre si elle est prête, sinon le français ; jamais d'erreur sans /shared/i18n.js.
    function T(k, fr, v) {
        var t = typeof W.__sbxBarreT === 'function' ? W.__sbxBarreT(k, fr, v) : fr;
        return v ? String(t).replace(/\{(\w+)\}/g, function (m, x) { return Object.prototype.hasOwnProperty.call(v, x) ? String(v[x]) : m; }) : t;
    }
    function note(texte, bouton) {
        var go = function () {
            styler();
            var n = document.getElementById('sbx-dr-note');
            if (!n) { n = document.createElement('div'); n.id = 'sbx-dr-note'; n.setAttribute('role', 'status'); (document.body || document.documentElement).appendChild(n); }
            while (n.firstChild) n.removeChild(n.firstChild);
            n.appendChild(document.createTextNode(texte));
            if (bouton) { var b = document.createElement('button'); b.type = 'button'; b.textContent = T("releve.actualiser", "Actualiser"); b.addEventListener('click', function () { location.reload(); }); n.appendChild(b); }
        };
        if (document.body) go(); else document.addEventListener('DOMContentLoaded', go);
    }
    function retirerNote() {
        document.documentElement.classList.remove('sbx-ancien');
        var n = document.getElementById('sbx-dr-note');
        if (n && n.parentNode) n.parentNode.removeChild(n);
    }
    function boutonActualiser() {
        var sel = '#rafraichir,#actualiser,#refresh,#btnRefresh,[data-rafraichir],[data-sbx-rafraichir]';
        var b = document.querySelector(sel);
        if (b) return b;
        var tous = document.querySelectorAll('button');
        for (var i = 0; i < tous.length; i++) if (/^\s*[⟳↻]?\s*(Actualiser|Rafraîchir)\s*$/i.test(tous[i].textContent || '')) return tous[i];
        return null;
    }
    function regle(k) {
        // Réponse définitive (fraîche ou erreur non 5xx) : la clé n'est plus « ancienne ».
        if (!anciennes[k]) return false;
        delete anciennes[k]; nbAnciennes--;
        if (nbAnciennes > 0) return false;
        if (relance) { retirerNote(); return false; }
        return true;
    }
    function frais(k) {
        if (!regle(k)) return;
        relance = true;
        var b = boutonActualiser();
        if (typeof W.sbxRafraichir === 'function') { retirerNote(); W.sbxRafraichir(); }
        else if (b) { retirerNote(); b.click(); }
        // sans bouton connu : rien (#4557, bandeau retiré à la demande du propriétaire)
    }
    function ancienne(k, v, motif) {
        if (!anciennes[k]) { anciennes[k] = true; nbAnciennes++; }
        if (motif !== 'panne') return;   // lent (#4257) : le dernier relevé s'affiche tel quel, ni flou ni note
        // Page « par carte » (Hall, #4328) : chaque cardlet (iframe) floute la sienne ; jamais toute la page.
        if (document.documentElement.getAttribute('data-sbx-dr-portee') === 'carte') return;
        document.documentElement.classList.add('sbx-ancien');
        note(T("releve.panne", "API injoignable : dernier relevé connu ({heure})", { heure: heure(v.t) }), true);
    }

    // Filet (#4237) : passé la fenêtre de démarrage, « actualisation en cours » ne peut plus rester affiché.
    setTimeout(function () {
        var n = document.getElementById('sbx-dr-note');
        if (n && !n.querySelector('button')) { anciennes = {}; nbAnciennes = 0; retirerNote(); }
    }, FENETRE_MS + 10000);

    W.fetch = function (entree, init) {
        var url = typeof entree === 'string' ? entree : (entree && entree.url) || String(entree);
        var k = methodeGet(entree, init) ? cle(url) : null;
        if (!k) return ORIG(entree, init);
        var v = lire(k);
        var reseau = ORIG(entree, init).then(function (r) {
            if (r.ok) {
                // Réponse fraîche : le flou se lève tout de suite, quel que soit le type ou la taille du corps (#4237).
                // Le corps n'est gardé qu'à part, s'il est du JSON ou du texte.
                var ct = r.headers.get('Content-Type') || '';
                recus[k] = true;
                if (/json|text/i.test(ct)) r.clone().text().then(function (t) { garder(k, t, ct); }, function () {});
                frais(k);
                return r;
            }
            if (r.status >= 500 && v) { ancienne(k, v, 'panne'); return reponse(v); }
            recus[k] = true;
            if (regle(k)) { relance = true; retirerNote(); }
            return r;
        }, function (e) {
            if (v) { ancienne(k, v, 'panne'); return reponse(v); }
            throw e;
        });
        if (!v || recus[k] || Date.now() - DEBUT > FENETRE_MS) return reseau;
        var minuterie;
        var attente = new Promise(function (ok) { minuterie = setTimeout(function () { ok(null); }, ATTENTE_MS); });
        return Promise.race([reseau.then(function (r) { clearTimeout(minuterie); return r; }), attente]).then(function (r) {
            if (r) return r;
            ancienne(k, v, 'lent');
            return reponse(v);
        });
    };
    W.__sbxDernier = { cle: cle, version: 1 };
})(window);
