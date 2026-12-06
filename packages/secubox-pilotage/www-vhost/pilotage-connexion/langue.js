// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.
//
// #4415 (bêta 3, lot F9b) : langue des pages de connexion d'une box légère. i18n.js est une COPIE servie ici (ce vhost n'a
// pas /shared/ et sa CSP n'admet que les scripts de /pilotage-connexion/) ; catalogue /pilotage-connexion/i18n/<langue>.json.
// Langue : sbx_lang de cette origine, sinon le navigateur, sinon fr-FR ; jamais d'appel au profil (aucune route d'auth ici).
// window.sbxPret : promesse résolue une fois le catalogue appliqué (ou tout de suite, en français, sans i18n.js).
(function (W) {
  "use strict";
  var I = W.sbxI18n;
  W.sbxPret = I ? I.charger("pilotage-connexion", I.detecter()).catch(function () { return "fr-FR"; }) : Promise.resolve("fr-FR");
  W.sbxT = function (k, fr, v) {
    return I ? I.T(k, fr, v) : fr.replace(/\{(\w+)\}/g, function (m, x) { return v && x in v ? v[x] : m; });
  };
})(window);
