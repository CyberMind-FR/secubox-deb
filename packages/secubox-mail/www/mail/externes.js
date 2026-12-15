// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.
//
// Boîtes externes filtrées (#4729) : liste, ajout par profil (OVH, Gmail, IMAP), « Filtrer maintenant » (filtrage
// sur place chez le fournisseur, geste manuel ; #4752 : « filtrer automatiquement », désactivé par défaut), retrait. #4744 : chaque boîte a son identifiant
// (ext-…) et appartient à une personne ; la boîte SecuBox est facultative (identité webmail + envoi seulement). S'appuie sur lire/ecrire/reussi/pastille/USERS/DEMO de la page (index.html).
(function () {
    'use strict';
    const g = id => document.getElementById(id);
    const COUL = ['vert', 'bleu', 'jaune', 'orange', 'rouge', 'violet'];
    let PROFILS = {}, LISTE = null, PROFIL = 'imap', DEP = null, OAUTH = false;
    const depuis = iso => { if (!iso) return 'jamais'; const m = Math.max(0, Math.round((Date.now() - new Date(iso)) / 60000)); return m < 60 ? 'il y a ' + m + ' min' : m < 2880 ? 'il y a ' + Math.round(m / 60) + ' h' : 'il y a ' + Math.round(m / 1440) + ' j'; };
    function cellule(tr, txt, cls) { const td = document.createElement('td'); if (cls) td.className = cls; if (txt instanceof Node) td.appendChild(txt); else td.textContent = txt; tr.appendChild(td); return td; }
    function spectre(c) {
        const total = COUL.reduce((n, k) => n + ((c && c[k]) || 0), 0);
        const d = document.createElement('div'); d.className = 'spectre'; d.style.height = '8px'; d.style.margin = '0'; d.title = COUL.map(k => k + ' ' + ((c && c[k]) || 0)).join(' · ');
        if (!total) { d.textContent = ''; return d; }
        COUL.forEach(k => { const n = (c[k] || 0); if (!n) return; const b = document.createElement('div'); b.style.flex = String(n); b.style.background = 'var(--c-' + k + ')'; d.appendChild(b); });
        return d;
    }
    function rendre() {
        const tb = g('bExt'); if (!tb) return; tb.replaceChildren();
        const vide = t => { const tr = document.createElement('tr'); const td = cellule(tr, t, 'vide'); td.colSpan = 7; tb.appendChild(tr); };
        if (!LISTE) return vide('—');
        if (!LISTE.length) return vide('Aucune boîte externe déclarée.');
        LISTE.forEach(e => {
            const tr = document.createElement('tr');
            cellule(tr, e.adresse || (e.user + ' @ ' + e.host), 'mono'); cellule(tr, e.local_user || 'aucune (filtrage seul)', e.local_user ? 'mono' : ''); cellule(tr, e.proprietaire || 'administrateur', e.proprietaire ? 'mono' : '');
            cellule(tr, (PROFILS[e.profil] || {}).nom || e.profil || '—');
            const etat = e.suspendu ? pastille('hors', 'suspendue') : e.ok === true ? pastille('ok', depuis(e.dernier)) : e.ok === false ? pastille('hors', e.erreur || 'échec', e.prochain_essai ? 'nouvel essai ' + new Date(e.prochain_essai).toLocaleString() : '') : pastille('neutre', 'jamais filtrée');
            const td = cellule(tr, etat);
            // #4750 : état de la connexion Google, jamais un jeton.
            if (e.auth === 'oauth') { td.append(' ', e.oauth_reconnexion ? pastille('hors', 'reconnexion Google requise') : e.oauth_connecte ? pastille('ok', 'connecté par Google') : pastille('neutre', 'Google à connecter')); }
            if (e.envoi_motif) { const s = document.createElement('small'); s.textContent = ' ' + e.envoi_motif; td.appendChild(s); }
            if (e.ok === false && e.prochain_essai) { const s = document.createElement('small'); s.textContent = ' nouvel essai ' + depuis(e.prochain_essai).replace('il y a ', 'dans '); td.appendChild(s); }
            const sp = cellule(tr, spectre(e.couleurs_30j)); sp.title = (e.filtres_total || 0) + ' message(s) filtré(s), ' + (e.deplaces_total || 0) + ' déplacé(s) chez le fournisseur';
            const a = cellule(tr, '');
            const bouton = (txt, cle, cls) => { const b = document.createElement('button'); b.type = 'button'; b.className = 'btn' + (cls ? ' ' + cls : ''); b.textContent = txt; b.dataset[cle] = e.id; a.append(b, ' '); };
            if (!e.suspendu) bouton('Filtrer maintenant', 'extRun');
            if (e.profil === 'gmail' && OAUTH) bouton(e.auth === 'oauth' && e.oauth_connecte && !e.oauth_reconnexion ? 'Reconnecter Google' : 'Connecter avec Google', 'extOauth', 'prim');
            if (e.auth === 'oauth' && e.oauth_connecte) bouton('Couper Google', 'extOauthCoupe');
            bouton(e.suspendu ? 'Reprendre' : 'Suspendre', e.suspendu ? 'extReprendre' : 'extSuspendre');
            const lab = document.createElement('label'); lab.title = 'Décoché (défaut) : observation, seuls les mots-clés $SBX-couleur sont posés. Coché : les messages sont aussi rangés (Quarantaine, Junk, dossiers des règles) chez le fournisseur.';
            const cb = document.createElement('input'); cb.type = 'checkbox'; cb.checked = e.deplacer === true; cb.dataset.extDepl = e.id;
            lab.append(cb, ' appliquer les déplacements'); a.append(lab, ' ');
            // #4752 : désactivé par défaut ; activé, la minuterie filtre la boîte toutes les 30 min.
            const la = document.createElement('label'); la.title = 'Décoché (défaut) : filtrage à la main seulement. Coché : la minuterie filtre cette boîte toutes les 30 min (attente après échecs, suspension et reconnexion Google respectées).';
            const ca = document.createElement('input'); ca.type = 'checkbox'; ca.checked = e.auto === true; ca.dataset.extAuto = e.id; ca.disabled = !!e.suspendu;
            la.append(ca, ' filtrer automatiquement'); a.append(la, ' ');
            bouton('Retirer', 'extDel', 'danger');
            tb.appendChild(tr);
        });
    }
    async function charger() {
        if (typeof DEMO !== 'undefined' && DEMO) { PROFILS = { ovh: { nom: 'OVH' }, gmail: { nom: 'Gmail' } }; LISTE = [{ id: 'ext-0123456789ab', local_user: 'marie@exemple.test', adresse: 'marie@ancien-domaine.fr', profil: 'ovh', mode: 'filtre', ok: true, dernier: new Date().toISOString(), couleurs_30j: { vert: 12, bleu: 30, jaune: 9, orange: 3, rouge: 2, violet: 1 } }]; rendre(); return; }
        try { const r = await lire('/externes'); LISTE = Array.isArray(r.externes) ? r.externes : null; PROFILS = r.profils || {}; DEP = r.deploiement || null; OAUTH = !!(r.oauth && r.oauth.configure); } catch (e) { LISTE = null; DEP = null; }
        const m = g('mExtDep'); if (m) { m.hidden = !(DEP && DEP.ok === false); m.textContent = DEP && DEP.ok === false ? 'Envoi non posé : la dernière pose a été défaite (' + (DEP.erreurs || []).join(' · ') + ').' : ''; }
        rendre();
    }
    async function versGoogle(id, b) {
        if (b) b.disabled = true;
        const r = await ecrire('POST', '/externes/' + encodeURIComponent(id) + '/oauth', {});
        if (b) b.disabled = false;
        if (reussi(r) && r.data && typeof r.data.url === 'string' && r.data.url.indexOf('https://accounts.google.com/') === 0) { window.location.assign(r.data.url); return true; }
        g('mExt').textContent = 'Connexion Google impossible : ' + ((r.data && r.data.detail) || r.statut || 'réseau'); return false;
    }
    const MOTIFS = { refus_google: 'accès refusé chez Google', autre_compte_google: 'le compte Google choisi n’est pas l’adresse déclarée (accès révoqué)', state_expire: 'délai de 10 minutes dépassé', state_inconnu_ou_rejoue: 'lien déjà utilisé', autre_porteur: 'connexion ouverte par une autre session', sans_refresh_token: 'Google n’a pas accordé d’accès hors ligne', portee_refusee: 'accès à la messagerie non accordé', google_injoignable: 'Google injoignable', boite_changee: 'boîte modifiée ou retirée entre-temps', navigateur_inconnu: 'connexion ouverte depuis un autre navigateur (recommencez depuis cette page)', session_illisible: 'session SecuBox illisible : reconnectez-vous', profil_illisible: 'compte Google non vérifié (accès révoqué)' };
    (function retourGoogle() {
        const q = new URLSearchParams(location.search); const o = q.get('oauth'); if (!o) return;
        const m = () => { const el = g('mExt'); if (el) el.textContent = o === 'ok' ? 'Boîte connectée par Google : elle peut être filtrée.' : 'Connexion Google refusée : ' + (MOTIFS[q.get('motif')] || q.get('motif') || 'erreur') + '.'; };
        if (document.readyState !== 'loading') m(); else document.addEventListener('DOMContentLoaded', m);
        history.replaceState(null, '', location.pathname + location.hash);
    })();
    function ouvrir(profil) {
        PROFIL = profil; const p = PROFILS[profil] || {}; const f = g('fExt'); f.hidden = false;
        const sel = g('eLocal'); sel.replaceChildren(); const vide = document.createElement('option'); vide.value = ''; vide.textContent = 'aucune (filtrage seul)'; sel.appendChild(vide); (typeof USERS !== 'undefined' && USERS || []).forEach(u => { const o = document.createElement('option'); o.value = o.textContent = (u.email || u.user || String(u)); sel.appendChild(o); });
        g('eHote').value = p.imap_host || ''; g('ePort').value = p.imap_port || 993; g('eSmtp').value = p.smtp_host || ''; g('eSmtpPort').value = p.smtp_port || 465;
        g('eNote').textContent = p.note || 'Transmis une fois, gardé par la box (root, 0600), jamais affiché';
        g('eOauthL').hidden = !(profil === 'gmail' && OAUTH); g('eOauth').checked = profil === 'gmail' && OAUTH;
    }
    document.addEventListener('click', async ev => {
        const pr = ev.target.closest('button[data-ext-profil]'); if (pr) { ouvrir(pr.dataset.extProfil); return; }
        const b = ev.target.closest('#bExt button'); if (!b) return;
        if (b.dataset.extOauth) { await versGoogle(b.dataset.extOauth, b); return; }
        if (b.dataset.extOauthCoupe) {
            if (!window.confirm('Couper la connexion Google de cette boîte ? L’accès accordé à la box est révoqué chez Google ; le filtrage s’arrête jusqu’à la prochaine connexion.')) return;
            b.disabled = true; const rc = await ecrire('POST', '/externes/' + encodeURIComponent(b.dataset.extOauthCoupe) + '/oauth/revoquer', {}); b.disabled = false;
            g('mExt').textContent = reussi(rc) ? 'Connexion Google coupée.' : 'Échec : ' + ((rc.data && rc.data.detail) || rc.statut || 'réseau'); charger(); return;
        }
        const susp = b.dataset.extSuspendre || b.dataset.extReprendre;
        if (susp) {
            b.disabled = true; const rs = await ecrire('POST', '/externes/' + encodeURIComponent(susp) + '/suspendre', { actif: !!b.dataset.extSuspendre }); b.disabled = false;
            g('mExt').textContent = reussi(rs) ? (b.dataset.extSuspendre ? 'Boîte suspendue : plus aucun filtrage, son propriétaire ne peut plus la retirer.' : 'Boîte reprise.') : 'Échec : ' + ((rs.data && rs.data.detail) || rs.statut || 'réseau');
            charger(); return;
        }
        const lu = b.dataset.extRun || b.dataset.extDel;
        const nom = ((LISTE || []).find(x => x.id === lu) || {}).adresse || lu;
        if (b.dataset.extDel && !window.confirm('Retirer ' + nom + ' ? Les messages restent chez le fournisseur, là où le filtrage les a rangés ; identifiants, envoi et identité du webmail sont retirés.')) return;
        b.disabled = true;
        const url = '/externes/' + encodeURIComponent(lu);
        let res = b.dataset.extRun ? await ecrire('POST', url + '/filtrer', {}) : await ecrire('DELETE', url);
        const det = res.data && res.data.detail;
        // Attente après échecs d'authentification : forcer reste un geste explicite (risque de verrouillage du compte).
        if (b.dataset.extRun && res.statut === 429 && window.confirm('Connexion refusée récemment par le fournisseur ; prochain essai prévu ' + (det && det.prochain_essai ? new Date(det.prochain_essai).toLocaleString() : 'plus tard') + '. Réessayer trop tôt peut faire verrouiller le compte chez lui. Forcer quand même ?')) res = await ecrire('POST', url + '/filtrer', { forcer: true });
        b.disabled = false;
        const motif = res.statut === 423 ? 'boîte suspendue.' : res.statut === 409 ? 'un filtrage de cette boîte est déjà en cours.' : res.statut === 429 ? 'en attente après des échecs de connexion' + (det && det.prochain_essai ? ' (prochain essai ' + new Date(det.prochain_essai).toLocaleString() + ')' : '') + '.' : ((res.data && (typeof res.data.detail === 'string' ? res.data.detail : '')) || res.statut || 'réseau');
        g('mExt').textContent = reussi(res) ? (b.dataset.extRun ? 'Filtrage lancé : nouveaux messages seulement, le résultat s’affiche dans la liste.' : 'Fait.') : 'Échec : ' + motif;
        charger();
    });
    document.addEventListener('change', async ev => {
        const au = ev.target.closest('input[data-ext-auto]');
        if (au) {
            au.disabled = true; const ra = await ecrire('POST', '/externes/' + encodeURIComponent(au.dataset.extAuto) + '/auto', { actif: au.checked });
            au.disabled = false; g('mExt').textContent = reussi(ra) ? (au.checked ? 'Filtrage automatique activé : toutes les 30 min.' : 'Filtrage automatique coupé : à la main seulement.') : 'Échec : ' + ((ra.data && ra.data.detail) || ra.statut || 'réseau');
            charger(); return;
        }
        const cb = ev.target.closest('input[data-ext-depl]'); if (!cb) return;
        cb.disabled = true; const res = await ecrire('POST', '/externes/' + encodeURIComponent(cb.dataset.extDepl) + '/deplacer', { actif: cb.checked });
        cb.disabled = false; g('mExt').textContent = reussi(res) ? (cb.checked ? 'Déplacements appliqués au prochain filtrage.' : 'Observation : mots-clés seulement, aucun déplacement.') : 'Échec : ' + ((res.data && res.data.detail) || res.statut || 'réseau');
        charger();
    });
    document.addEventListener('submit', async ev => {
        if (ev.target.id !== 'fExt') return; ev.preventDefault();
        const num = id => parseInt(g(id).value, 10) || undefined;
        const oauth = PROFIL === 'gmail' && OAUTH && g('eOauth').checked;
        const corps = { auth: oauth ? 'oauth' : 'mot_de_passe', profil: PROFIL, local_user: g('eLocal').value || undefined, adresse: g('eAdresse').value.trim().toLowerCase() || undefined, user: g('eUser').value.trim() || g('eAdresse').value.trim(), password: g('ePass').value || undefined, host: g('eHote').value.trim().toLowerCase() || undefined, port: num('ePort'), smtp_host: g('eSmtp').value.trim().toLowerCase() || undefined, smtp_port: num('eSmtpPort'), envoi: g('eEnvoi').checked, deplacer: g('eDeplacer').checked };
        if (!corps.user || (!corps.password && !oauth)) { g('mExt').textContent = 'Identifiant et mot de passe sont requis.'; return; }
        const bt = g('bExtAjout'); bt.disabled = true; let res = await ecrire('POST', '/externes', corps);
        const deja = res.statut === 409 && (LISTE || []).find(x => x.adresse === (corps.adresse || corps.user.toLowerCase()));
        if (deja && window.confirm('L’adresse ' + deja.adresse + ' est déjà déclarée (' + deja.id + '). La remplacer (identifiants et réglages d’envoi) ?')) { corps.remplacer = true; corps.id = deja.id; res = await ecrire('POST', '/externes', corps); }
        bt.disabled = false; g('ePass').value = '';
        g('mExt').textContent = reussi(res) && res.data && res.data.avertissement ? res.data.avertissement : reussi(res) ? 'Boîte déclarée : rien n’est filtré tant que vous ne cliquez pas « Filtrer maintenant » ; seuls les messages arrivés à partir de maintenant le seront.' : 'Enregistrement impossible : ' + ((res.data && res.data.detail) || res.statut || 'réseau');
        if (reussi(res)) g('fExt').hidden = true;
        if (reussi(res) && oauth && res.data && res.data.id && await versGoogle(res.data.id)) return;
        charger();
    });
    document.addEventListener('click', ev => { if (ev.target.closest('[data-t="externe"]')) setTimeout(charger, 0); });
    if (document.readyState !== 'loading') setTimeout(charger, 300); else document.addEventListener('DOMContentLoaded', () => setTimeout(charger, 300));
})();
