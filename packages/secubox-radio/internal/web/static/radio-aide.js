// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Externalisé pour la CSP script-src 'self' (radio/micro, #1238-suite).
var T=function(k,fr){ return window.sbxI18n ? window.sbxI18n.T(k,fr) : fr; };   // #4390
window.SBXAide&&SBXAide({
  root: document.querySelector('.wrap')||document.body,
  zones: function(){ return [
    {el:document.querySelector('.lecteur'),       label:T("aide.lecteur", "Lecteur — flux en direct, lecture/pause, volume")},
    {el:document.querySelector('.playlist'),      label:T("aide.file", "File — les morceaux à venir (playlist du parc)")},
    {el:document.getElementById('chat'),          label:T("aide.antenne", "Antenne — le chat du parc, en direct")},
    {el:document.querySelector('.proposer-micro'),label:T("aide.proposer", "Proposer — ajouter un morceau à l’antenne")}
  ].filter(function(z){return z.el;}); }
});
