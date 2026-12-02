// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

/**
 * SecuBox-Deb :: veille du kiosque, le dé 3D à l'écran (#3489)
 * CyberMind — https://cybermind.fr
 *
 * Chargé par /shared/sidebar.js (même origine, `script-src 'self'`), DOM bâti par createElement (aucune chaîne HTML).
 * Actif SEULEMENT dans le kiosque : la console locale du port 9078. Ailleurs, rien.
 * Lit GET /api/v1/system/kiosk/status (veille.actif, veille.ecran_min). Veille active : après ecran_min moins 20 s sans
 * entrée (pointeur, clavier, toucher, molette), le dé SecuBox couvre l'écran sur fond noir. Le service
 * secubox-kiosk-veille gèle ensuite Chromium : l'image du dé reste affichée sans calcul. Toute entrée retire le calque
 * (après le dégel, l'événement suivant suffit). prefers-reduced-motion : dé immobile.
 */
(function () {
    'use strict';
    if (window.SbxVeilleKiosque) return;
    if (String(window.location.port) !== '9078') return;

    var AVANCE_MS = 20000;
    var RELECTURE_MS = 5 * 60 * 1000;
    var EVENEMENTS = ['pointermove', 'pointerdown', 'keydown', 'touchstart', 'wheel'];
    var etat = { actif: false, delaiMs: 0, minuterie: null, calque: null };

    function jeton() { try { return localStorage.getItem('sbx_token'); } catch (e) { return null; } }

    function reduit() {
        try { return window.matchMedia('(prefers-reduced-motion: reduce)').matches; } catch (e) { return false; }
    }

    function chargerDe() {
        if ((window.customElements && customElements.get('sbx-dice')) || document.querySelector('script[src="/shared/sbx-dice.js"]')) return;
        var s = document.createElement('script');
        s.src = '/shared/sbx-dice.js';
        s.defer = true;
        document.head.appendChild(s);
    }

    function poserCalque() {
        if (etat.calque) return;
        var c = document.createElement('div');
        c.id = 'sbx-veille-kiosque';
        c.setAttribute('aria-hidden', 'true');
        var st = c.style;
        st.position = 'fixed'; st.top = '0'; st.left = '0'; st.right = '0'; st.bottom = '0';
        st.zIndex = '2147483647'; st.background = '#000'; st.cursor = 'none';
        st.display = 'flex'; st.alignItems = 'center'; st.justifyContent = 'center';
        var taille = Math.max(120, Math.round(Math.min(window.innerWidth, window.innerHeight) * 0.45));
        var de = document.createElement('sbx-dice');
        de.setAttribute('size', String(taille));
        de.setAttribute('speed', '2');
        de.setAttribute('fov', '40');
        if (reduit()) de.setAttribute('paused', '');
        c.appendChild(de);
        document.body.appendChild(c);
        etat.calque = c;
    }

    function retirerCalque() {
        if (!etat.calque) return;
        etat.calque.remove();
        etat.calque = null;
    }

    function armer() {
        if (etat.minuterie) clearTimeout(etat.minuterie);
        etat.minuterie = null;
        if (etat.actif) etat.minuterie = setTimeout(poserCalque, etat.delaiMs);
    }

    function activite() { retirerCalque(); armer(); }

    function appliquer(statut) {
        var v = statut && statut.veille;
        var ecran = v && Number(v.ecran_min);
        var actif = !!(v && v.actif === true && ecran >= 1 && ecran <= 1440);
        var delai = actif ? Math.max(5000, ecran * 60000 - AVANCE_MS) : 0;
        if (actif === etat.actif && delai === etat.delaiMs) return;
        etat.actif = actif; etat.delaiMs = delai;
        if (actif) chargerDe(); else retirerCalque();
        armer();
    }

    function lire() {
        var h = { Accept: 'application/json' };
        var t = jeton();
        if (t) h.Authorization = 'Bearer ' + t;
        return fetch('/api/v1/system/kiosk/status', { credentials: 'same-origin', cache: 'no-store', headers: h })
            .then(function (r) { return r.ok ? r.json() : null; })
            .then(appliquer)
            .catch(function () { /* API injoignable : on garde l'état connu */ });
    }

    EVENEMENTS.forEach(function (n) { window.addEventListener(n, activite, { capture: true, passive: true }); });
    window.SbxVeilleKiosque = { lire: lire };
    lire();
    setInterval(lire, RELECTURE_MS);
})();
