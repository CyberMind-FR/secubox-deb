-- SPDX-License-Identifier: LicenseRef-CMSD-1.0
-- Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
-- Source-Disclosed License — All rights reserved except as expressly granted.
-- See LICENCE-CMSD-1.0.md for terms.
--
-- SecuBox-Deb :: boîtes externes filtrées (#4729) : usurpation d'une adresse externe déclarée.
-- Liste : /etc/rspamd/sbx_externes.map (une adresse par ligne, écrite par `mailctl externes deploy`, relue à chaud).
-- Fonction globale appelée par sbx_arc_en_ciel.lua (lot 1) : vraie => violet, raison « usurpation ».
-- MIROIR : lib/mail/externes.py::usurpation_externe (seule testée) ; toute modification dans les deux fichiers.

local rspamd_logger = require "rspamd_logger"
local adresses = {}

rspamd_config:add_map({
  url = '/etc/rspamd/sbx_externes.map',
  type = 'callback',
  description = 'SecuBox : adresses externes déclarées (#4729)',
  callback = function(contenu)
    local t = {}
    for l in tostring(contenu or ''):gmatch('[^\r\n]+') do
      local a = l:gsub('%s+', ''):lower()
      if a ~= '' and not a:match('^#') then t[a] = true end
    end
    adresses = t
  end,
})

function sbx_externe_usurpation(task, dmarc, spf, dkim)
  if task:get_user() then return false end
  local f = task:get_from('mime')
  if not f or not f[1] or not f[1].addr then return false end
  if not adresses[f[1].addr:lower()] then return false end
  -- IP client inconnue (filtrage d'une boîte externe sans Authentication-Results reconnu) : SPF ne compte pas.
  local ip = task:get_from_ip()
  if not ip or not ip:is_valid() then spf = 'none' end
  local r = dmarc == 'fail' or (dkim ~= 'allow' and spf ~= 'pass')
  if r then rspamd_logger.infox(task, 'sbx_externes: usurpation d\'une adresse externe') end
  return r
end
