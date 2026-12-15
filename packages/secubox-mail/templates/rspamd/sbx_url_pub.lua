-- SPDX-License-Identifier: LicenseRef-CMSD-1.0
-- Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
-- Source-Disclosed License — All rights reserved except as expressly granted.
-- See LICENCE-CMSD-1.0.md for terms.
--
-- SecuBox-Deb :: messagerie arc-en-ciel, LOT 3c : liens publicitaires et traqueurs EN OBSERVATION (#4722).
--
-- Symboles, tous de POIDS 0 (aucune action rspamd changée) :
--   SBX_URL_PUB        lien vers une régie publicitaire     options : part=<0..1>, liens=<n>
--   SBX_URL_TRAQUEUR   lien ou image vers un traqueur       options : liens=<n>
--   SBX_PIXEL_SUIVI    image distante 1×1 ou 2×2 (ou listée traqueur)
--   SBX_DESABONNEMENT  en-tête List-Unsubscribe présent
-- La part publicitaire (liens pub + traqueurs / liens totaux) est lue par sbx_arc_en_ciel.lua (raison « publicitaire »).
--
-- Cartes : /etc/rspamd/sbx_pub.map et /etc/rspamd/sbx_traqueurs.map, un domaine par ligne, exportées depuis les listes
-- d'ad-guard de l'hôte par `mailctl pub rafraichir` (minuterie quotidienne). rspamd relit seul un fichier modifié.
-- Correspondance par suffixe : x.y.regie.example est trouvé si regie.example est listé.
-- Mesure : sbx:pub:AAAAMMJJ (hash champ -> nombre), lu par `mailctl pub stats`.

local lua_redis = require "lua_redis"
local rspamd_logger = require "rspamd_logger"

local N = 'sbx_url_pub'

local carte_pub = rspamd_config:add_map({
  url = '/etc/rspamd/sbx_pub.map',
  type = 'set',
  description = 'SecuBox : domaines publicitaires (#4722, lot 3c)',
})
local carte_traq = rspamd_config:add_map({
  url = '/etc/rspamd/sbx_traqueurs.map',
  type = 'set',
  description = 'SecuBox : domaines traqueurs (#4722, lot 3c)',
})

local redis_params = lua_redis.parse_redis_server(N)

-- Durée de vie des compteurs = stats_jours des couleurs (même JSON que sbx_arc_en_ciel.lua), 40 j par défaut, bornée.
local stats_jours = 40
rspamd_config:add_map({
  url = '/etc/rspamd/sbx_arc_en_ciel.json',
  type = 'callback',
  description = 'SecuBox : durée des compteurs des liens publicitaires (#4722)',
  callback = function(contenu)
    local v = tonumber(tostring(contenu):match('"stats_jours"%s*:%s*(%d+)'))
    if v and v >= 1 and v <= 3650 then stats_jours = v end
  end,
})

local function listee(carte, hote)
  if not carte or not hote or hote == '' then return false end
  local h = hote:lower()
  while h do
    if carte:get_key(h) then return true end
    local _, fin = h:find('%.')
    if not fin then return false end
    h = h:sub(fin + 1)
    if not h:find('%.') then return false end   -- jamais un TLD seul
  end
  return false
end

local function compter(task, champs)
  if not redis_params then return end
  local cle = 'sbx:pub:' .. os.date('!%Y%m%d')
  for _, c in ipairs(champs) do
    lua_redis.redis_make_request(task, redis_params, cle, true, function(err, n)
      if not err and tonumber(n) == 1 then
        lua_redis.redis_make_request(task, redis_params, cle, true, function() end, 'EXPIRE',
          { cle, tostring(math.floor(stats_jours * 86400)) })
      end
    end, 'HINCRBY', { cle, c, '1' })
  end
end

local function pixels(task)
  local n_pix, n_traq = 0, 0
  for _, p in ipairs(task:get_text_parts() or {}) do
    if p:is_html() then
      local html = p:get_html()
      if html then
        pcall(function()
          html:foreach_tag('img', function(tag)
            local ex = tag:get_extra()
            if type(ex) == 'table' and not ex.embedded then
              local w, h = tonumber(ex.width) or 0, tonumber(ex.height) or 0
              local src = ex.src and tostring(ex.src) or ''
              local hote = src:match('^%a[%w+.-]*://([^/:?#]+)')
              if hote then
                if (w > 0 and w <= 2 and h > 0 and h <= 2) then n_pix = n_pix + 1 end
                if listee(carte_traq, hote) then n_traq = n_traq + 1 end
              end
            end
            return false
          end)
        end)
      end
    end
  end
  return n_pix, n_traq
end

local id = rspamd_config:register_symbol({
  name = 'SBX_URL_PUB',
  type = 'normal',
  score = 0.0,
  group = 'sbx_arc_en_ciel',
  description = 'SecuBox : liens vers des régies publicitaires (observation, poids nul)',
  callback = function(task)
    if task:get_user() then return end                  -- départ : rien à mesurer
    local urls = task:get_urls(false) or {}
    local total, n_pub, n_traq = 0, 0, 0
    for _, u in ipairs(urls) do
      local hote = u:get_host()
      if hote and hote ~= '' then
        total = total + 1
        if listee(carte_traq, hote) then n_traq = n_traq + 1
        elseif listee(carte_pub, hote) then n_pub = n_pub + 1 end
      end
    end
    local n_pix, img_traq = pixels(task)
    local champs = { 'messages' }
    if total > 0 and n_pub + n_traq > 0 then
      local part = (n_pub + n_traq) / total
      task:insert_result('SBX_URL_PUB', 1.0, string.format('part=%.2f', part), 'liens=' .. (n_pub + n_traq))
      if n_pub > 0 then champs[#champs + 1] = 'avec_pub' end
    end
    if n_traq + img_traq > 0 then
      task:insert_result('SBX_URL_TRAQUEUR', 1.0, 'liens=' .. (n_traq + img_traq))
      champs[#champs + 1] = 'avec_traqueur'
    end
    if n_pix > 0 then
      task:insert_result('SBX_PIXEL_SUIVI', 1.0, 'images=' .. n_pix)
      champs[#champs + 1] = 'pixel'
    end
    if task:get_header('List-Unsubscribe') then
      task:insert_result('SBX_DESABONNEMENT', 1.0)
      champs[#champs + 1] = 'desabonnement'
    end
    compter(task, champs)
  end,
})

for _, s in ipairs({
  { 'SBX_URL_TRAQUEUR', 'liens ou images vers un traqueur' },
  { 'SBX_PIXEL_SUIVI', 'image distante 1×1 (pixel de suivi)' },
  { 'SBX_DESABONNEMENT', 'en-tête List-Unsubscribe présent' },
}) do
  rspamd_config:register_symbol({
    name = s[1], type = 'virtual', parent = id, score = 0.0, group = 'sbx_arc_en_ciel',
    description = 'SecuBox : ' .. s[2] .. ' (observation, poids nul)',
  })
end

rspamd_logger.infox(rspamd_config, '%s: liens publicitaires et traqueurs en observation', N)
