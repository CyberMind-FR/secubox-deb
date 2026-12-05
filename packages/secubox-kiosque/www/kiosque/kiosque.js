// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.
// Kiosque distant (#3330) : lecture seule, API EXISTANTES du maître (même origine), session de
// l'utilisateur (jeton sbx_token). Une seule écriture (#3374) : « Ça ne marche plus ? Je débloque », route d'usager bornée. Jamais de données inventées : une valeur absente reste « — ». Tout le texte passe par
// textContent (jamais de HTML injecté). Appairage par QR : version suivante.
'use strict';

const RAFRAICHIR_MS = 15000;
const VEILLE_MS = 60000;
const MAITRE = '';                         // pastille du maître : ses API hub/WAF/radio en direct
const etat = { boxes: [], choisie: MAITRE };

// Traduction (#4336) : le français reste la source ; sans /shared/i18n.js (ou sous node), T rend le français.
const T = (k, fr, v) => (typeof window !== 'undefined' && window.sbxI18n ? window.sbxI18n.T(k, fr, v) : fr.replace(/\{(\w+)\}/g, (m, x) => v && x in v ? v[x] : m));
const LOCALE = () => (typeof document !== 'undefined' && document.documentElement.lang) || 'fr';
const $ = (id) => document.getElementById(id);
const texte = (id, v) => { const n = $(id); if (n) n.textContent = (v === undefined || v === null || v === '') ? '—' : String(v); };
const jeton = () => { try { return localStorage.getItem('sbx_token') || ''; } catch (e) { return ''; } };

function versConnexion() {
  location.replace('/login.html?redirect=' + encodeURIComponent('/kiosque/'));
}

async function api(chemin) {
  const t = jeton();
  if (!t) { versConnexion(); return null; }
  try {
    const r = await fetch(chemin, { headers: { Authorization: 'Bearer ' + t }, credentials: 'same-origin', cache: 'no-store' });
    if (r.status === 401) { versConnexion(); return null; }
    if (!r.ok) return null;
    return await r.json();
  } catch (e) {
    return null;
  }
}

function nombre(o, cles) {
  if (!o || typeof o !== 'object') return null;
  for (const c of cles) {
    const v = o[c];
    if (typeof v === 'number' && Number.isFinite(v)) return v;
  }
  return null;
}

function duree(s) {
  if (typeof s !== 'number' || !Number.isFinite(s)) return null;
  const j = Math.floor(s / 86400), h = Math.floor((s % 86400) / 3600), m = Math.floor((s % 3600) / 60);
  return j > 0 ? T("duree.jours", "{j} j {h} h", { j, h }) : T("duree.heures", "{h} h {m} min", { h, m });
}

// ---- données d'une box du maillage, lues dans l'inventaire du pilotage du maître (0.2.0) ----
// Fonction pure (testée sous node) : jamais de valeur inventée, null quand l'inventaire ne la porte pas.
function nombreInv(inv, chemin) {
  const v = inv ? inv[chemin] : undefined;
  const n = typeof v === 'string' && v.trim() !== '' ? Number(v) : v;
  return typeof n === 'number' && Number.isFinite(n) ? n : null;
}
function donneesBox(d) {
  const inv = d && typeof d.inventaire === 'object' && d.inventaire ? d.inventaire : {};
  const total = nombreInv(inv, 'Device.DeviceInfo.MemoryStatus.Total');
  const libre = nombreInv(inv, 'Device.DeviceInfo.MemoryStatus.Free');
  const cpu = nombreInv(inv, 'Device.DeviceInfo.ProcessStatus.CPUUsage');
  const echecs = nombreInv(inv, 'Device.X_SECUBOX_Services.FailedNumberOfEntries');
  const iface = inv['Device.X_SECUBOX_Pilotage.Interface'];
  const liees = inv['Device.X_SECUBOX_Pilotage.MainsLiees'];
  return {
    etat: d && d.en_ligne ? T("box.en_ligne", "en ligne") : T("box.hors_ligne", "hors ligne"),
    etatDetail: echecs === null ? null : (echecs === 0 ? T("box.aucun_echec", "aucun service en échec") : T("box.echecs", "{n} service(s) en échec", { n: echecs })),
    memoire: total && libre !== null ? Math.round(100 * (total - libre) / total) + ' %' : null,
    memoireDetail: libre === null ? null : T("memoire.dispo", "{n} Mo disponibles", { n: Math.round(libre / 1024) }),
    charge: cpu === null ? null : Math.round(cpu) + ' %',
    uptime: duree(nombreInv(inv, 'Device.DeviceInfo.UpTime')),
    interface: iface === 'distante' || iface === 'locale' ? iface : null,
    mainsLiees: typeof liees === 'boolean' ? (liees ? T("oui", "oui") : T("non", "non")) : null,
    agent: d && typeof d.agent_version === 'string' && d.agent_version ? d.agent_version : null,
  };
}

// ---- box du maillage (liste, pastilles, onglet Box) ----
function pastille(libelle, enLigne, cle) {
  const bouton = document.createElement('button');
  bouton.type = 'button';
  bouton.className = 'pastille';
  bouton.setAttribute('role', 'tab');
  bouton.setAttribute('aria-selected', String(etat.choisie === cle));
  const pt = document.createElement('span');
  pt.className = 'point ' + (enLigne ? 'ok' : 'ko');
  pt.setAttribute('aria-hidden', 'true');
  bouton.append(pt, document.createTextNode(libelle));
  bouton.addEventListener('click', () => { etat.choisie = cle; dessinerBoxes(); rafraichir(); });
  return bouton;
}

function dessinerBoxes() {
  const p = $('boxes'), l = $('liste-boxes');
  p.replaceChildren(); l.replaceChildren();
  p.append(pastille(T("pastille.maitre", "le maître"), true, MAITRE));
  for (const b of etat.boxes) {
    p.append(pastille(b.nom, b.en_ligne, b.nom));

    const li = document.createElement('li');
    const nom = document.createElement('span');
    nom.className = 'nom';
    nom.textContent = b.nom;
    const info = document.createElement('span');
    info.className = 'detail';
    info.textContent = (b.en_ligne ? T("box.en_ligne", "en ligne") : T("box.hors_ligne", "hors ligne")) + ' · ' + (b.interface === 'distante' ? T("interface.distante", "interface distante") : T("interface.locale", "interface locale"));
    const a = document.createElement('a');
    a.className = 'bouton';
    a.rel = 'noopener noreferrer';
    a.target = '_blank';
    a.textContent = T("box.ouvrir", "Ouvrir l’administration");
    // même chemin que la Flotte : box distante = connexion du maître (code à usage unique) ; box locale = son admin relayé
    a.href = b.interface === 'distante'
      ? '/api/v1/pilotage/boxes/' + encodeURIComponent(b.nom) + '/connexion-vhost'
      : 'https://admin.' + encodeURIComponent(b.nom) + '.secubox.in/';
    li.append(nom, info, a);
    l.append(li);
  }
}

async function chargerBoxes() {
  const d = await api('/api/v1/pilotage/boxes');
  if (!d) return;
  const liste = Array.isArray(d) ? d : (Array.isArray(d.boxes) ? d.boxes : []);
  etat.boxes = liste.filter((b) => b && typeof b.nom === 'string');
  dessinerBoxes();
}

// ---- le maître (hub, WAF, radio) : seules les box servies par CE maître ont ces API en direct ----
async function chargerMaitre() {
  const [sante, memoire, uptime, reseau, waf, radio] = await Promise.all([
    api('/api/v1/hub/system_health'), api('/api/v1/hub/memory'), api('/api/v1/hub/uptime'),
    api('/api/v1/hub/network_summary'), api('/api/v1/waf/stats'), api('/api/v1/radio/current'),
  ]);
  if (etat.choisie !== MAITRE) return;       // une box a été choisie entre-temps : ses données priment
  if (sante) {
    texte('a-etat', sante.overall);
    texte('a-etat-detail', Array.isArray(sante.issues) && sante.issues.length ? T("sante.arrets", "{n} service(s) à l’arrêt", { n: sante.issues.length }) : T("sante.aucun_arret", "aucun service à l’arrêt"));
    $('v-etat').textContent = T("veille.etat", "État : {etat}", { etat: sante.overall ?? '—' });
  }
  if (memoire) {
    const pc = nombre(memoire, ['percent']);
    texte('a-memoire', pc === null ? null : Math.round(pc) + ' %');
    const dispo = nombre(memoire, ['available_mb']);
    texte('a-memoire-detail', dispo === null ? '' : T("memoire.dispo", "{n} Mo disponibles", { n: dispo }));
  }
  if (uptime) texte('a-uptime', duree(nombre(uptime, ['seconds'])));
  if (reseau) {
    texte('r-wan', reseau.wan_status === 'connected' ? T("wan.connectee", "connectée") : (reseau.wan_status ? T("wan.coupee", "coupée") : null));
    texte('r-lan', reseau.lan_ip && reseau.lan_ip !== 'N/A' ? reseau.lan_ip : null);
    texte('r-mode', reseau.mode || reseau.network_mode || null);
  }
  const bloques = nombre(waf, ['total_blocked', 'blocked', 'bloques', 'blocks', 'total']);
  texte('s-bloques', bloques);
  texte('s-detail', waf ? T("waf.maitre", "pare-feu applicatif du maître") : T("waf.indisponible", "statistiques du pare-feu indisponibles"));
  if (radio && radio.piste && !radio.silence) {
    texte('m-titre', radio.piste.titre || radio.piste.title || radio.piste.nom);
    texte('m-detail', radio.piste.artiste || radio.piste.artist || '');
  } else {
    texte('m-titre', radio ? T("radio.silence", "silence") : null);
    texte('m-detail', radio ? '' : T("radio.indisponible", "radio indisponible"));
  }
  texte('a-charge', null);
  texte('a-charge-detail', T("charge.bientot", "bientôt"));
  texte('a-pilotage', T("pilotage.maitre", "maître du maillage"));
  texte('a-pilotage-detail', T("pilotage.boxes", "{n} box pilotée(s)", { n: etat.boxes.length }));
  $('liaison').textContent = T("liaison.maitre", "via le maître · {heure}", { heure: new Date().toLocaleTimeString(LOCALE(), { hour: '2-digit', minute: '2-digit' }) });
}

// ---- une box du maillage : son inventaire ; sécurité, réseau et médias en direct restent ceux du maître ----
async function chargerBox(nom) {
  const d = await api('/api/v1/pilotage/boxes/' + encodeURIComponent(nom));
  if (etat.choisie !== nom) return;          // autre pastille choisie entre-temps
  const v = donneesBox(d || {});
  texte('a-etat', d ? v.etat : null);
  texte('a-etat-detail', v.etatDetail);
  texte('a-memoire', v.memoire);
  texte('a-memoire-detail', v.memoireDetail);
  texte('a-charge', v.charge);
  texte('a-charge-detail', v.charge === null ? T("charge.non_relevee", "non relevée par cette box") : T("charge.processeur", "processeur"));
  texte('a-uptime', v.uptime);
  texte('a-pilotage', v.interface === null ? null : T("interface." + v.interface, 'interface ' + v.interface));
  texte('a-pilotage-detail', T("pilotage.detail", "mains liées : {liees} · agent {agent}", { liees: v.mainsLiees ?? '—', agent: v.agent ?? '—' }));
  for (const id of ['s-bloques', 'r-wan', 'r-lan', 'r-mode', 'm-titre']) texte(id, null);
  texte('s-detail', T("box.stats_maitre", "statistiques en direct : maître seulement"));
  texte('m-detail', T("box.medias_maitre", "médias : maître seulement"));
  $('v-etat').textContent = nom + ' : ' + (d ? v.etat : '—');
  $('liaison').textContent = T("liaison.box", "{nom} via le maître · {heure}", { nom, heure: new Date().toLocaleTimeString(LOCALE(), { hour: '2-digit', minute: '2-digit' }) });
}

// ---- « Ça ne marche plus ? Je débloque » (#3374) : route d'usager BORNÉE (pause de 24 h au plus, jamais de durcissement) ----
const TV_API = '/api/v1/ad-guard/adblock-tv/protection/usager';
const DUREES = [15, 60, 240, 1440];          // 24 h au plus : l'usager ne fait qu'une pause (#3374)
const ID_TV = /^(toutes|[a-z0-9-]{1,40})$/;

// Fonction pure (testée sous node) : le corps de la demande, ou null si le geste sort des bornes.
function corpsDeblocage(tv, geste, minutes) {
  if (typeof tv !== 'string' || !ID_TV.test(tv)) return null;
  return geste === 'pause' && DUREES.includes(minutes) ? { tv, geste, minutes } : null;
}

async function chargerTv() {
  const d = await api(TV_API + '/tv');
  const s = $('k-tv');
  if (!d || !Array.isArray(d.tv) || !s) return;
  const v = s.value;
  while (s.options.length > 1) s.remove(1);
  for (const t of d.tv) {
    if (!t || typeof t.id !== 'string' || typeof t.nom !== 'string') continue;
    const o = document.createElement('option');
    o.value = t.id;
    o.textContent = t.nom + (t.pause_jusqu_a ? T("tv.en_pause", " (en pause)") : '');
    s.append(o);
  }
  s.value = [...s.options].some((o) => o.value === v) ? v : 'toutes';
}

async function debloquer(geste, minutes) {
  const corps = corpsDeblocage($('k-tv').value, geste, minutes);
  const retour = $('k-retour');
  if (!corps) { retour.textContent = T("debloque.refuse", "geste refusé"); return; }
  const t = jeton();
  if (!t) { versConnexion(); return; }
  const boutons = document.querySelectorAll('#debloque button');
  for (const b of boutons) b.disabled = true;
  try {
    const r = await fetch(TV_API + '/debloquer', { method: 'POST', headers: { Authorization: 'Bearer ' + t, 'Content-Type': 'application/json' },
      credentials: 'same-origin', cache: 'no-store', body: JSON.stringify(corps) });
    if (r.status === 401) { versConnexion(); return; }
    const j = await r.json().catch(() => ({}));
    $('k-retour').textContent = r.ok ? (j.message || T("debloque.fait", "fait")) : (r.status === 429 ? T("debloque.trop", "trop de demandes, réessayer dans quelques minutes")
      : T("debloque.refus", "refusé : {detail}", { detail: typeof j.detail === 'string' ? j.detail : 'HTTP ' + r.status }));
    if (r.ok) chargerTv();
  } catch (e) {
    $('k-retour').textContent = T("debloque.injoignable", "box injoignable");
  } finally {
    for (const b of boutons) b.disabled = false;
  }
}

// ---- onglets, veille, rafraîchissement ----
function montrer(ecran) {
  for (const s of document.querySelectorAll('.ecran')) s.classList.toggle('actif', s.id === 'ecran-' + ecran);
  for (const o of document.querySelectorAll('.onglet')) o.classList.toggle('actif', o.dataset.ecran === ecran);
}

let minuteurVeille = null;
function reveil() {
  $('veille').hidden = true;
  clearTimeout(minuteurVeille);
  minuteurVeille = setTimeout(() => { $('veille').hidden = false; horloge(); }, VEILLE_MS);
}
function horloge() {
  const d = new Date();
  $('v-heure').textContent = d.toLocaleTimeString(LOCALE(), { hour: '2-digit', minute: '2-digit' });
  $('v-date').textContent = d.toLocaleDateString(LOCALE(), { weekday: 'long', day: 'numeric', month: 'long' });
}

async function rafraichir() {
  if (document.visibilityState === 'hidden') return;
  const choisie = etat.choisie;
  await Promise.all([chargerBoxes(), choisie === MAITRE ? chargerMaitre() : chargerBox(choisie)]);
}

document.addEventListener('DOMContentLoaded', async () => {
  try { if (window.sbxI18n) await window.sbxI18n.charger('kiosque'); } catch (e) { /* catalogue absent : la page reste en français */ }
  for (const o of document.querySelectorAll('.onglet')) o.addEventListener('click', () => montrer(o.dataset.ecran));
  $('veille').addEventListener('click', reveil);
  for (const ev of ['pointerdown', 'keydown']) document.addEventListener(ev, reveil, { passive: true });
  setInterval(horloge, 10000);
  for (const b of document.querySelectorAll('#debloque [data-minutes]')) b.addEventListener('click', () => debloquer('pause', Number(b.dataset.minutes)));
  chargerTv();
  reveil();
  rafraichir();
  setInterval(rafraichir, RAFRAICHIR_MS);
  if ('serviceWorker' in navigator) navigator.serviceWorker.register('/kiosque/sw.js', { scope: '/kiosque/' }).catch(() => {});
});
