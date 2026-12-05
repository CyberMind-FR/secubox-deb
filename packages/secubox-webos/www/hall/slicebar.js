/*
  SPDX-License-Identifier: LicenseRef-CMSD-1.0
  Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>

  SecuBox #1352 — comportement de la BARRE DE SLICES partagée (« double bullet »).

  window.SBXSliceBar(container, opts) construit une barre de pied et gère la
  rotation entre slices. Le cardlet reste maître de SON contenu : il fournit la
  liste des slices et reçoit onShow(i) pour n'afficher que la slice courante.

    opts.slices : [{ label, host, tone, href, open }]
        label — libellé de la slice (affiché au centre)
        host  — hôte du service (pastille cliquable à droite) ; optionnel
        tone  — teinte de la puce au repos (nom de variable CSS, ex. "coral")
        open  — fonction appelée au clic sur la pastille ; à défaut, href est
                envoyé au Hall par postMessage {sbx:'voir', url:href}
    opts.onShow(i, slice) — appelé à chaque changement de slice

  COUCHES DE COMPORTEMENT (génériques, chaînées, désactivables/overridables par
  cardlet — cf. HIG) :
    • auto     — rotation. opts.autoMs (défaut 9000 ; 0 = off ; jamais sous
                 prefers-reduced-motion).
    • pause    — au survol (local + {sbx:'survol'|'quitte'} du Hall). Désactiver :
                 opts.pauseOnHover:false (le Hall reste maître via postMessage).
    • click    — clic sur une puce → sélection MANUELLE + fige (puces vertes) ;
                 recliquer la MÊME puce engagée REPREND l'auto.
    • persist  — la slice figée survit refresh + visites (localStorage, clé
                 opts.key || pathname). Désactiver : opts.persist:false.
    • preview  — survoler une puce montre transitoirement SA slice et revient à
                 l'engagée au relâchement. Désactiver : opts.preview:false.
                 Aperçu LÉGER (sans le onShow coûteux) : opts.onPreview(i, slice).
*/
(function () {
  "use strict";
  // i18n (#4359) : T lu AU RENDU ; sans /shared/i18n.js (cardlets), le français d'origine.
  var T = function (k, fr, v) {
    return window.sbxI18n ? window.sbxI18n.T(k, fr, v)
      : String(fr).replace(/\{(\w+)\}/g, function (m, x) { return v && x in v ? v[x] : m; });
  };
  function E(t, c) { var e = document.createElement(t); if (c) e.className = c; return e; }

  window.SBXSliceBar = function (container, opts) {
    opts = opts || {};
    var slices = opts.slices || [];
    var i = 0, mode = "auto", timer = null;

    // Mémoire du mode entre rafraîchissements ET visites (localStorage, par
    // cardlet). Une PAUSE manuelle (puce figée) doit survivre ; le survol, non.
    var KEY = "sbx-slice:" + (opts.key || (location && location.pathname) || "");
    function persist() {
      if (opts.persist === false) return; // couche persist désactivable
      try { localStorage.setItem(KEY, JSON.stringify({ mode: mode, i: i })); } catch (e) {}
    }

    var bar  = E("div", "sbx-bar");
    var dots = E("div", "sbx-dots auto");
    var lab  = E("span", "sbx-lab");
    var host = E("button", "sbx-host"); host.type = "button";
    var info = E("span", "sbx-info");
    bar.appendChild(dots); bar.appendChild(lab); bar.appendChild(host); bar.appendChild(info);

    slices.forEach(function (s, k) {
      var b = E("button"); b.type = "button";
      b.setAttribute("aria-label", s.label || T("slicebar.slice_n", "Slice {n}", { n: k + 1 }));
      b.title = s.label || T("slicebar.slice_n", "Slice {n}", { n: k + 1 });
      if (s.tone) b.style.background = "var(--" + s.tone + ")";
      b.addEventListener("click", function () { manual(k); });
      // COUCHE preview : survoler une puce montre transitoirement SA slice ; on
      // revient à la slice engagée au relâchement. Générique ; le cardlet peut
      // désactiver (opts.preview:false) ou alléger (opts.onPreview) si onShow est
      // coûteux (fetch). Un clic pendant le preview engage la slice.
      b.addEventListener("mouseenter", function () { preview(k); });
      dots.appendChild(b);
    });
    dots.addEventListener("mouseleave", function () { previewEnd(); });

    host.addEventListener("click", function () {
      var s = slices[i]; if (!s) return;
      if (typeof s.open === "function") { s.open(); return; }
      if (s.href) { try { parent.postMessage({ sbx: "voir", url: s.href }, "*"); } catch (e) {} }
    });

    function paint() {
      Array.prototype.forEach.call(dots.children, function (b, k) { b.classList.toggle("on", k === i); });
      var s = slices[i] || {};
      lab.textContent = s.label || "";
      host.textContent = s.host || "";
      host.style.display = s.host ? "" : "none";
      host.title = s.host ? T("slicebar.ouvrir", "Ouvrir {x}", { x: s.host }) : "";
      if (typeof opts.onShow === "function") opts.onShow(i, s);
    }
    function show(k) { committed = null; if (!slices.length) return; i = ((k % slices.length) + slices.length) % slices.length; paint(); }

    // COUCHE preview (survol) : on affiche la slice k SANS l'engager. `committed`
    // retient la slice réellement choisie ; on y revient au previewEnd(). onShow
    // par défaut (le cardlet peut fournir onPreview pour un aperçu léger).
    var committed = null;
    function preview(k) {
      if (opts.preview === false || !slices.length) return;
      k = ((k % slices.length) + slices.length) % slices.length;
      if (k === i && committed === null) return;
      if (committed === null) committed = i;
      i = k;
      if (typeof opts.onPreview === "function") {
        Array.prototype.forEach.call(dots.children, function (b, n) { b.classList.toggle("on", n === i); });
        lab.textContent = (slices[i] || {}).label || "";
        opts.onPreview(i, slices[i] || {});
      } else { paint(); }
    }
    function previewEnd() { if (committed === null) return; var c = committed; committed = null; i = c; paint(); }
    // Un clic sur une puce FIGE le choix (MANUEL, puces vertes) et met la
    // rotation en PAUSE. Recliquer sur la MÊME puce déjà sélectionnée REPREND la
    // rotation auto. Le mode (et la slice figée) est mémorisé (persist()).
    function manual(k) {
      var cur = committed !== null ? committed : i; // pendant un preview, i est déplacé
      if (mode === "manuel" && k === cur) { reprendreAuto(); return; }
      mode = "manuel"; dots.className = "sbx-dots manuel"; stop(); show(k); persist();
    }
    function reprendreAuto() {
      mode = "auto"; dots.className = "sbx-dots auto"; persist();
      if (!hovered) start();
    }
    function tick() { if (mode === "auto" && !hovered) show(i + 1); }
    // Rotation RALENTIE (défaut 9 s) et jamais sous prefers-reduced-motion.
    var reduce = false;
    try { reduce = matchMedia("(prefers-reduced-motion: reduce)").matches; } catch (e) {}
    function start() {
      if (reduce || opts.autoMs === 0 || slices.length <= 1) return;
      stop(); timer = setInterval(tick, opts.autoMs || 9000);
    }
    function stop() { if (timer) { clearInterval(timer); timer = null; } }

    // PAUSE AU SURVOL DE TOUTE LA CARDLET (pas seulement la barre) : on lit sans
    // que ça tourne. `hovered` gèle aussi un tick déjà programmé. Le Hall peut
    // pauser à distance quand la souris est AU-DESSUS de la carte (postMessage).
    var hovered = false;
    function enter() { hovered = true; stop(); }
    function leave() { hovered = false; if (mode === "auto") start(); }
    var root = document.documentElement;
    if (opts.pauseOnHover !== false) { // couche pause (survol local) désactivable
      root.addEventListener("mouseenter", enter);
      root.addEventListener("mouseleave", leave);
      root.addEventListener("focusin", enter);
      bar.addEventListener("mouseenter", enter);
      bar.addEventListener("mouseleave", function () { /* le survol carte gère la reprise */ });
    }
    addEventListener("message", function (ev) {
      var d = ev && ev.data; if (!d || !d.sbx) return;
      if (d.sbx === "survol" || d.sbx === "pause") enter();
      else if (d.sbx === "quitte" || d.sbx === "reprend") leave();
    });

    container.appendChild(bar);
    // Restauration : une PAUSE manuelle survit aux refresh et aux visites. On
    // reprend la slice figée sans relancer la rotation ; sinon, mode auto normal.
    var saved = null;
    try { saved = JSON.parse(localStorage.getItem(KEY) || "null"); } catch (e) {}
    if (saved && saved.mode === "manuel" && typeof saved.i === "number"
        && saved.i >= 0 && saved.i < slices.length) {
      mode = "manuel"; dots.className = "sbx-dots manuel"; show(saved.i);
    } else {
      show(0); start();
    }

    return {
      el: bar,
      show: show,
      manual: manual,
      count: function () { return slices.length; },
      current: function () { return i; },
      setInfo: function (html) { info.innerHTML = html || ""; }
    };
  };
})();
