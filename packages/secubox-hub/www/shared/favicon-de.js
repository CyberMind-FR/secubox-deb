/* SPDX-License-Identifier: LicenseRef-CMSD-1.0
   Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
   Source-Disclosed License — All rights reserved except as expressly granted.
   See LICENCE-CMSD-1.0.md for terms.

   Favicon de l'admin = le vrai dé SecuBox qui tourne (#4561). Les images viennent du thème Plymouth
   (outils/generer-favicon-de.py). Secours : <link rel="icon"> sur le GIF animé (Firefox l'anime).
   Animation : la bande PNG (16 images 32x32) est découpée sur un canvas, ~12 i/s, et poussée dans le
   <link>. Un seul intervalle ; arrêt quand l'onglet est caché ; favicon fixe sous prefers-reduced-motion ;
   sans canvas, le GIF reste. Pas pour le Hall public (il garde le sien). */
(function () {
  'use strict';
  if (window.__sbxFaviconDe) return;
  window.__sbxFaviconDe = true;
  if (/^\/hall(\/|$)/.test(location.pathname)) return;

  var T = 32, N = 16, DELAI = 83;
  var GIF = '/shared/favicon-de.gif', FIXE = '/shared/favicon-de.png', BANDE = '/shared/favicon-de-bande.png';

  function poser(href, type) {
    var l = document.getElementById('sbx-favicon-de');
    if (!l) {
      Array.prototype.slice.call(document.querySelectorAll('link[rel~="icon"], link[rel="shortcut icon"]'))
        .forEach(function (o) { if (o.parentNode) o.parentNode.removeChild(o); });
      l = document.createElement('link');
      l.id = 'sbx-favicon-de';
      l.rel = 'icon';
      document.head.appendChild(l);
    }
    l.type = type;
    l.sizes = '32x32';
    l.href = href;
    return l;
  }

  var reduit = window.matchMedia && matchMedia('(prefers-reduced-motion: reduce)').matches;
  var lien = poser(reduit ? FIXE : GIF, reduit ? 'image/png' : 'image/gif');
  if (reduit) return;

  var cv, ctx;
  try {
    cv = document.createElement('canvas');
    cv.width = cv.height = T;
    ctx = cv.getContext && cv.getContext('2d');
    if (!ctx || !cv.toDataURL) return;
  } catch (e) { return; }

  var img = new Image(), timer = null, i = 0;
  function image() {
    ctx.clearRect(0, 0, T, T);
    ctx.drawImage(img, i * T, 0, T, T, 0, 0, T, T);
    i = (i + 1) % N;
    try { lien.type = 'image/png'; lien.href = cv.toDataURL('image/png'); } catch (e) { arreter(); }
  }
  function arreter() { if (timer) { clearInterval(timer); timer = null; } }
  function demarrer() { if (!timer && !document.hidden) timer = setInterval(image, DELAI); }

  img.onload = function () {
    document.addEventListener('visibilitychange', function () { document.hidden ? arreter() : demarrer(); });
    demarrer();
  };
  img.src = BANDE;
})();
