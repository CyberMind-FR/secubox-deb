-- SPDX-License-Identifier: LicenseRef-CMSD-1.0
-- Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
-- Source-Disclosed License — All rights reserved except as expressly granted.
-- See LICENCE-CMSD-1.0.md for terms.
--
-- SecuBox-Deb :: messagerie arc-en-ciel, LOT 1 : couleurs locales EN OBSERVATION (#4722).
--
-- Chaque courriel ENTRANT reçoit une couleur (vert, bleu, jaune, orange, rouge, violet) et deux en-têtes :
--   X-SBX-Couleur: <couleur>; raison=<raison>
--   X-SBX-Score:   <score rspamd>
-- Le symbole SBX_COULEUR_<COULEUR> (poids 0) garde la couleur dans l'historique rspamd.
--
-- Ce que la règle ne fait JAMAIS (lot 1) :
--   · changer l'action rspamd : tous ses symboles pèsent 0, aucune force_action, aucun refus ;
--   · trier : aucun Sieve ne lit encore X-SBX-Couleur ;
--   · (lot 3c) la raison « publicitaire » ne change que la couleur de l'en-tête, jamais l'action ;
--   · écrire une adresse en clair : les affinités sont des empreintes BLAKE2 (clé redis), et le journal ne cite que la couleur.
--
-- Affinités : un courriel ENVOYÉ par une session authentifiée enregistre (boîte, destinataire) dans le redis du conteneur
-- (déjà là pour le bayésien), clé sbx:aff:<empreinte BLAKE2 À CLÉ>, durée de vie `affinite_jours`. La clé
-- (/etc/rspamd/sbx_arc_en_ciel.key, root seul, lue au chargement par le processus principal) vient de
-- /etc/secubox/secrets/mail-couleurs.key ; absente ou illisible : affinités inactives, jamais d'empreinte sans clé.
-- Un courriel reçu d'un correspondant à qui la boîte a écrit (ou répondu) n'est vert que si l'expéditeur est
-- AUTHENTIFIÉ (DMARC aligné, DKIM valide de son domaine, ou SPF valide de l'enveloppe) : l'enveloppe seule ne suffit pas.
-- Mesure : compteur par jour sbx:couleurs:AAAAMMJJ (hash couleur -> nombre), lu par `mailctl couleurs stats`.
--
-- Seuils : /etc/rspamd/sbx_arc_en_ciel.json, rendu depuis /etc/secubox/mail.toml [couleurs] par `mailctl couleurs deploy`.
-- La table de décision est reproduite À L'IDENTIQUE dans lib/mail/couleurs.py (decider), seule testée : toute
-- modification se fait dans les deux fichiers.

local lua_mime = require "lua_mime"
local lua_redis = require "lua_redis"
local rspamd_logger = require "rspamd_logger"
local hash = require "rspamd_cryptobox_hash"
local ucl = require "ucl"

local N = 'sbx_arc_en_ciel'

-- Valeurs provisoires (lot 1) : à caler sur la mesure d'une semaine.
local seuils = {
  actif = true,
  seuil_orange = 4.0,
  seuil_rouge = 10.0,
  seuil_violet = 20.0,
  bleu_score_max = 2.0,
  affinite_jours = 180,
  stats_jours = 40,
  pub_actif = true,
  pub_part_min = 0.3,
  pub_liens_min = 2,
  pub_couleur = 'orange',
}

local function charge(contenu)
  local parser = ucl.parser()
  local ok, err = parser:parse_string(contenu)
  if not ok then
    rspamd_logger.errx(rspamd_config, '%s: seuils illisibles: %s', N, err)
    return
  end
  local t = parser:get_object()
  if type(t) ~= 'table' then return end
  for k, v in pairs(t) do
    if seuils[k] ~= nil and type(v) == type(seuils[k]) then seuils[k] = v end
  end
  -- Lot 3c : la raison publicitaire ne pose jamais vert, bleu ni violet, même si le JSON est altéré.
  if seuils.pub_couleur ~= 'jaune' and seuils.pub_couleur ~= 'orange' and seuils.pub_couleur ~= 'rouge' then
    seuils.pub_couleur = 'orange'
  end
end

rspamd_config:add_map({
  url = '/etc/rspamd/sbx_arc_en_ciel.json',
  type = 'callback',
  description = 'SecuBox : seuils des couleurs arc-en-ciel (#4722)',
  callback = charge,
})

local cle_hash = nil
do
  local f = io.open('/etc/rspamd/sbx_arc_en_ciel.key', 'r')
  if f then
    local k = (f:read('*a') or ''):gsub('%s+', '')
    f:close()
    if #k >= 32 then cle_hash = k end
  end
  if not cle_hash then
    rspamd_logger.warnx(rspamd_config, '%s: clé d\'empreinte absente, affinités inactives', N)
  end
end

local redis_params = lua_redis.parse_redis_server(N)
if not redis_params then
  rspamd_logger.warnx(rspamd_config, '%s: pas de redis, affinités et compteurs inactifs', N)
end

-- ── Table de décision (miroir : lib/mail/couleurs.py::decider) ─────────────
local function decider(e, s)
  if e.virus then return 'violet', 'virus' end
  if e.usurpation_locale then return 'violet', 'usurpation' end
  if e.score >= s.seuil_violet then return 'violet', 'score' end
  if e.score >= s.seuil_rouge then return 'rouge', 'score' end
  if e.score >= s.seuil_orange then return 'orange', 'score' end
  local auth_ko = e.dmarc == 'fail' or e.dkim == 'reject' or (e.spf == 'fail' and e.dkim ~= 'allow')
  if auth_ko then return 'orange', 'authentification' end
  if e.affinite and e.auth_expediteur then return 'vert', 'correspondant' end
  if s.pub_actif and e.pub_liens >= s.pub_liens_min and e.pub_part >= s.pub_part_min then
    return s.pub_couleur, 'publicitaire'
  end
  if e.dmarc == 'allow' and e.score < s.bleu_score_max then return 'bleu', 'dmarc_aligne' end
  return 'jaune', 'inconnu'
end

local COULEURS = { 'vert', 'bleu', 'jaune', 'orange', 'rouge', 'violet' }

-- Le login SMTP peut être « boîte@domaine » ou, via le SSO du webmail, « boîte@domaine*maître » : on ne garde que la boîte.
local function boite_authentifiee(task)
  local u = task:get_user()
  if not u then return nil end
  local b = (tostring(u):match('^([^*]+)') or ''):lower()
  if b == '' then return nil end
  return b
end

local function empreinte(locale, externe)
  return 'sbx:aff:' .. hash.create_specific_keyed(cle_hash, 'blake2', locale .. '|' .. externe):hex():sub(1, 32)
end

local function destinataires(task)
  local r = task:get_recipients('smtp') or {}
  local out = {}
  for _, a in ipairs(r) do
    if a.addr and a.addr ~= '' then out[#out + 1] = a.addr:lower() end
  end
  return out
end

local function expediteur(task)
  local f = task:get_from('smtp')
  if f and f[1] and f[1].addr and f[1].addr ~= '' then return f[1].addr:lower() end
  f = task:get_from('mime')
  if f and f[1] and f[1].addr and f[1].addr ~= '' then return f[1].addr:lower() end
  return nil
end

-- ── Affinités : apprend au départ, consulte à l'arrivée (symbole de poids 0) ──
local id_aff = rspamd_config:register_symbol({
  name = 'SBX_AFFINITE',
  type = 'normal',
  score = 0.0,
  group = 'sbx_arc_en_ciel',
  description = 'SecuBox : expéditeur déjà écrit ou répondu par la boîte (observation)',
  callback = function(task)
    if not redis_params or not cle_hash or not seuils.actif then return end
    local boite = boite_authentifiee(task)
    if boite then
      -- Départ : la boîte écrit à ces destinataires.
      local ttl = tostring(math.floor(seuils.affinite_jours * 86400))
      for _, rc in ipairs(destinataires(task)) do
        if rc ~= boite then
          lua_redis.redis_make_request(task, redis_params, rc, true,
            function(err) if err then rspamd_logger.infox(task, '%s: affinité non apprise: %s', N, err) end end,
            'SETEX', { empreinte(boite, rc), ttl, '1' })
        end
      end
      return
    end
    local exp = expediteur(task)
    if not exp then return end
    local cles = {}
    for _, rc in ipairs(destinataires(task)) do cles[#cles + 1] = empreinte(rc, exp) end
    if #cles == 0 then return end
    lua_redis.redis_make_request(task, redis_params, exp, false,
      function(err, data)
        if not err and tonumber(data) and tonumber(data) > 0 then
          task:insert_result('SBX_AFFINITE', 1.0)
        end
      end,
      'EXISTS', cles)
  end,
})

for _, c in ipairs(COULEURS) do
  rspamd_config:register_symbol({
    name = 'SBX_COULEUR_' .. c:upper(),
    type = 'virtual',
    parent = id_aff,
    score = 0.0,
    group = 'sbx_arc_en_ciel',
    description = 'SecuBox : couleur arc-en-ciel ' .. c .. ' (observation, poids nul)',
  })
end

-- Expéditeur (adresse des affinités) authentifié : DMARC aligné, DKIM valide de SON domaine, ou SPF valide quand
-- l'adresse est celle de l'enveloppe (SPF authentifie le domaine de l'enveloppe).
local function auth_expediteur(task, dmarc, spf)
  if dmarc == 'allow' then return true end
  local f = task:get_from('smtp')
  local env = f and f[1] and f[1].domain and f[1].domain ~= '' and f[1].domain:lower() or nil
  if spf == 'pass' and env then return true end
  local dom = env
  if not dom then
    local m = task:get_from('mime')
    dom = m and m[1] and m[1].domain and m[1].domain:lower() or nil
  end
  if not dom then return false end
  local r = task:get_symbol('R_DKIM_ALLOW')
  for _, sym in ipairs(r or {}) do
    for _, o in ipairs(sym.options or {}) do
      local d = tostring(o):match('^([^:]+)')
      if d and d:lower() == dom then return true end
    end
  end
  return false
end

-- Usurpation de la box : l'expéditeur affiché est d'un domaine destinataire (donc local) et son authentification échoue.
local function usurpation_locale(task, dmarc_ko, spf_ko, dkim_ok)
  local f = task:get_from('mime')
  if not f or not f[1] or not f[1].domain then return false end
  local dom = f[1].domain:lower()
  for _, rc in ipairs(destinataires(task)) do
    if rc:match('@(.+)$') == dom then
      return dmarc_ko or (spf_ko and not dkim_ok)
    end
  end
  return false
end

rspamd_config:register_symbol({
  name = 'SBX_ARC_EN_CIEL',
  type = 'postfilter',
  priority = 5,
  callback = function(task)
    -- Un en-tête X-SBX-* venu de l'extérieur n'est jamais cru : retiré à chaque passage, règle active ou non
    -- (Postfix le retire aussi, header_checks, indépendamment de rspamd).
    lua_mime.modify_headers(task, { remove = { ['X-SBX-Couleur'] = 0, ['X-SBX-Score'] = 0, ['X-SBX-Antivirus'] = 0 } })
    -- Lot 3a : clamd est sur une autre box (gk6). Pas de verdict n'est PAS « propre » : le message passe (jamais
    -- bloqué parce que gk6 est arrêté) mais porte X-SBX-Antivirus: injoignable. Posé AVANT tout retour anticipé :
    -- l'en-tête existe même couleurs désactivées (le refus d'un virus est alors porté par antivirus.conf).
    local av = (task:has_symbol('CLAM_VIRUS') and 'virus') or (task:has_symbol('CLAM_VIRUS_FAIL') and 'injoignable') or nil
    if av then
      lua_mime.modify_headers(task, { add = { ['X-SBX-Antivirus'] = { value = av, order = 1 } } })
    end
    if not seuils.actif then return end
    if boite_authentifiee(task) then return end          -- départ : pas de couleur
    if #destinataires(task) == 0 then return end
    local score = task:get_metric_score('default')[1] or 0
    local has = function(s) return task:has_symbol(s) end
    local dmarc = has('DMARC_POLICY_ALLOW') and 'allow'
      or ((has('DMARC_POLICY_REJECT') or has('DMARC_POLICY_QUARANTINE') or has('DMARC_POLICY_SOFTFAIL')) and 'fail')
      or 'none'
    local spf = has('R_SPF_FAIL') and 'fail' or (has('R_SPF_SOFTFAIL') and 'softfail') or (has('R_SPF_ALLOW') and 'pass') or 'none'
    local dkim = has('R_DKIM_ALLOW') and 'allow' or (has('R_DKIM_REJECT') and 'reject') or 'none'
    local e = {
      score = score,
      virus = has('CLAM_VIRUS'),
      dmarc = dmarc, spf = spf, dkim = dkim,
      affinite = has('SBX_AFFINITE'),
      pub_part = 0, pub_liens = 0,
    }
    -- Lot 3c : part publicitaire posée par sbx_url_pub.lua (options part=, liens= du symbole SBX_URL_PUB).
    for _, sym in ipairs(task:get_symbol('SBX_URL_PUB') or {}) do
      for _, o in ipairs(sym.options or {}) do
        local k, v = tostring(o):match('^(%a+)=([%d.]+)$')
        if k == 'part' then e.pub_part = tonumber(v) or 0 elseif k == 'liens' then e.pub_liens = tonumber(v) or 0 end
      end
    end
    e.auth_expediteur = auth_expediteur(task, dmarc, spf)
    e.usurpation_locale = usurpation_locale(task, dmarc == 'fail', spf == 'fail', dkim == 'allow')
    -- #4729 : adresse externe déclarée (sbx_externes.lua) usurpée => même raison « usurpation ».
    if not e.usurpation_locale and type(sbx_externe_usurpation) == 'function' then
      e.usurpation_locale = sbx_externe_usurpation(task, dmarc, spf, dkim)
    end
    local couleur, raison = decider(e, seuils)
    task:insert_result('SBX_COULEUR_' .. couleur:upper(), 1.0, raison)
    lua_mime.modify_headers(task, {
      add = {
        ['X-SBX-Couleur'] = { value = couleur .. '; raison=' .. raison, order = 1 },
        ['X-SBX-Score'] = { value = string.format('%.2f', score), order = 1 },
      },
    })
    rspamd_logger.infox(task, '%s: couleur %s (%s)', N, couleur, raison)
    if redis_params then
      local cle = 'sbx:couleurs:' .. os.date('!%Y%m%d')
      lua_redis.redis_make_request(task, redis_params, cle, true, function(err, n)
        -- Durée de vie posée une seule fois, à la création du champ du jour.
        if not err and tonumber(n) == 1 then
          lua_redis.redis_make_request(task, redis_params, cle, true, function() end, 'EXPIRE',
            { cle, tostring(math.floor(seuils.stats_jours * 86400)) })
        end
      end, 'HINCRBY', { cle, couleur, '1' })
      if raison == 'publicitaire' then
        local cp = 'sbx:pub:' .. os.date('!%Y%m%d')
        lua_redis.redis_make_request(task, redis_params, cp, true, function() end, 'HINCRBY', { cp, 'publicitaire', '1' })
      end
      -- Lot 2 : histogramme des scores par tranche entière (bornée -10..50) pour le calibrage automatique.
      local cs = 'sbx:scores:' .. os.date('!%Y%m%d')
      local tr = tostring(math.max(-10, math.min(50, math.floor(score))))
      lua_redis.redis_make_request(task, redis_params, cs, true, function(err, n)
        if not err and tonumber(n) == 1 then
          lua_redis.redis_make_request(task, redis_params, cs, true, function() end, 'EXPIRE',
            { cs, tostring(math.floor(seuils.stats_jours * 86400)) })
        end
      end, 'HINCRBY', { cs, tr, '1' })
      if av then
        local ca = 'sbx:antivirus:' .. os.date('!%Y%m%d')
        lua_redis.redis_make_request(task, redis_params, ca, true, function(err, n)
          if not err and tonumber(n) == 1 then
            lua_redis.redis_make_request(task, redis_params, ca, true, function() end, 'EXPIRE',
              { ca, tostring(math.floor(seuils.stats_jours * 86400)) })
          end
        end, 'HINCRBY', { ca, av, '1' })
      end
    end
  end,
})
