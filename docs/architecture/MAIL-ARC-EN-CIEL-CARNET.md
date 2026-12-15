<!--
  SPDX-License-Identifier: LicenseRef-CMSD-1.0
  Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
  Source-Disclosed License — All rights reserved except as expressly granted.
  See LICENCE-CMSD-1.0.md for terms.
-->

# Carnet d'architecture inversée — Messagerie SecuBox « arc-en-ciel »

*Carnet du 2026-12-15. Architecture relue à partir de ce qui tourne réellement sur gk2 (pas de la
conception seule), complétée par ce qui est en cours. Chaque figure porte un prompt d'imagerie pour
produire une illustration. Issues : #4719 (listes), #4722 (arc-en-ciel). Conception :
`docs/superpowers/specs/2026-12-15-mail-arc-en-ciel-design.md`.*

## 0. État prouvé, à la date du carnet

| Brique | État | Preuve |
|---|---|---|
| Listes mlmmj (`secubox-mail` 2.18.1) | déployé, validé gk2 | HISTORY 15/12 : discussion, annonces modérées, double opt-in |
| Lot 1 couleurs (`secubox-mail` 2.19.0) | déployé en observation, validé gk2 | en-tête forgé retiré, `jaune; raison=inconnu` posé |
| Lot 2 Sieve deux niveaux + auto-apprentissage | en développement | PR à venir — NON DÉPLOYÉ |
| Lot 3a ClamAV déporté sur gk6 + signatures SBX signées + collecte labo (absorbe 3b) | PR #4728 (mail 2.23.0, clamav 0.2.0), DÉPLOIEMENT : NON FAIT | — |
| Lot 3b ClamAV officiel partagé par le maillage | absorbé par 3a (gk6) | — |
| Lot 4 réputation partagée entre box | prévu | — |
| Lot 5 listes branchées sur la couleur | prévu | — |

## 1. Vue d'ensemble — où vit chaque pièce

```
Internet ──SMTP──▶ gk2 hôte (nftables DEFAULT DROP, DNAT 25/465/587/993)
                     │
                     ▼
              LXC « mail » (10.100.0.10, Debian bookworm)
   ┌──────────────────────────────────────────────────────────────────┐
   │ Postfix 3.7 ─ header_checks (/^X-SBX-/ IGNORE)                   │
   │     │  milter                                                    │
   │     ▼                                                            │
   │ rspamd 3.4 ── règle sbx_arc_en_ciel (poids 0, observation)        │
   │     │   ├─ SPF / DKIM / DMARC                                    │
   │     │   ├─ ClamAV (arrêté : base vide) ── lot 3a                 │
   │     │   └─ Redis : affinités (HMAC à clé, 180 j), compteurs/jour  │
   │     ▼  X-SBX-Couleur, X-SBX-Score                                │
   │ Dovecot 2.3 ── Sieve global (lot 2) ─▶ Sieve utilisateur (lot 2)  │
   │     │                                                            │
   │     ├─▶ INBOX / À vérifier / Junk / Quarantaine / Factures       │
   │     └─ imapsieve : gestes Junk ⇄ ham ─▶ rspamd learn + affinités │
   │ mlmmj 1.3.0 ── transport Postfix, listes /var/spool/mlmmj/<nom>  │
   └──────────────────────────────────────────────────────────────────┘
                     ▲ lxc-attach (mailctl, root)
   gk2 hôte : secubox-mail API (FastAPI, socket Unix) ◀─ nginx ◀─ sbxwaf ◀─ HAProxy TLS 1.3
              pages Aurora : Messagerie, Listes, Couleurs, Mon courrier
              /etc/secubox/mail.toml  [couleurs] [couleurs.politique]
              /etc/secubox/secrets/mail-couleurs.key (0640) ─copie─▶ LXC (0600)
              /var/log/secubox/audit.log
```

**Prompt d'imagerie — figure 1 :**
> Isometric technical illustration of a small home security appliance drawn as a translucent dark-blue
> box (#060d1b) with cyan edges. Inside, a glass container labelled "mail" holds a vertical pipeline of
> five stations: a mail gate (Postfix), a prism (rspamd) splitting each envelope into one of six coloured
> beams — green, blue, yellow, orange, red, violet — a sorting desk (Sieve) with folders, a small vault
> labelled "Quarantaine", and a printing press for mailing lists. Outside the container, a control tower
> (API and web pages) connected by a single thin cable. Envelopes enter from the left from a stylised
> internet cloud. Clean vector style, flat colours, subtle glow, French labels, no people, no logos.

## 2. Le chemin d'un message

1. **Entrée** — Postfix reçoit ; `header_checks` jette tout `X-SBX-*` venu de l'extérieur.
2. **Évaluation** — rspamd calcule son score, puis le post-filtre `sbx_arc_en_ciel` décide la couleur
   dans cet ordre : violet → rouge → orange → vert → bleu → jaune.
   - violet : virus ClamAV, usurpation d'un domaine de la box, score ≥ 20 ;
   - rouge : score ≥ 10 ; orange : score ≥ 4 ou échec SPF/DKIM/DMARC ;
   - vert : la boîte a déjà écrit à l'expéditeur **et** l'expéditeur est authentifié ;
   - bleu : DMARC aligné et score < 2 ; jaune : le reste.
3. **Marquage** — en-têtes `X-SBX-Couleur: <c>; raison=…` et `X-SBX-Score`, compteur du jour.
   L'action rspamd n'est jamais changée (symboles de poids 0).
4. **Tri** (lot 2) — Sieve global : violet → Quarantaine + `stop` ; rouge → Junk. Puis Sieve utilisateur :
   règles toutes faites activées par la personne.
5. **Apprentissage** (lot 2) — déplacer vers/hors Junk apprend rspamd et ajuste les affinités ;
   recalage quotidien des seuils, borné.
6. **Collecte** (lot 3) — pièce violette ou ClamAV → file de `sas-analyse` ; détonation sur gk6 seulement.

**Prompt d'imagerie — figure 2 :**
> A horizontal storyboard in six panels showing the journey of one envelope through a security
> mail system, dark navy background, cyan line art. Panel 1: envelope passes a gate that removes a
> forged coloured sticker. Panel 2: envelope enters a crystal prism, six coloured lights fan out,
> one beam selected. Panel 3: a coloured tag is stamped on the envelope. Panel 4: a sorting desk with
> labelled trays "INBOX", "À vérifier", "Indésirables", a locked violet vault "Quarantaine". Panel 5:
> a hand moves an envelope from the spam tray back to the inbox and a small gear turns ("apprentissage").
> Panel 6: a suspicious attachment is sealed in a test tube and sent to a distant lab. Minimal, legible,
> French captions under each panel.

## 3. La décision de couleur — table de vérité

| Ordre | Couleur | Condition (seuils provisoires, `mail.toml [couleurs]`) | Traitement lot 2 |
|---|---|---|---|
| 1 | violet | virus, usurpation domaine local, score ≥ 20 | Quarantaine, l'utilisateur ne peut pas l'en sortir |
| 2 | rouge | score ≥ 10 | Indésirables |
| 3 | orange | score ≥ 4 ou échec d'authentification | rien par défaut ; règle « À vérifier » |
| 4 | vert | affinité **et** expéditeur authentifié | livré ; renvoi possible |
| 5 | bleu | DMARC aligné et score < 2 | livré |
| 6 | jaune | le reste | livré |

Invariants : ordre des seuils validé avant écriture ; le violet ne se relâche jamais automatiquement ;
aucune règle ne supprime ni ne refuse tant que l'observation n'est pas close.

**Prompt d'imagerie — figure 3 :**
> A vertical decision ladder infographic with six rungs coloured from top violet, red, orange,
> green, blue, yellow on a dark background. Each rung has a short French condition and an icon:
> biohazard and mask for violet, flame for red, question mark for orange, handshake for green,
> shield with check for blue, empty silhouette for yellow. An envelope drops from the top and stops
> at the first rung whose condition matches. Flat vector, high contrast, accessible colours,
> no decorative clutter.

## 4. Données et secrets

| Donnée | Où | Forme | Durée |
|---|---|---|---|
| Affinités (boîte, correspondant) | Redis du LXC | HMAC à clé, jamais en clair | 180 j (réglable) |
| Compteurs de couleurs | Redis du LXC | par jour | 40 j |
| Clé HMAC | `/etc/secubox/secrets/mail-couleurs.key` → LXC 0600 | 64 o | rotation manuelle |
| Seuils et politique | `/etc/secubox/mail.toml` | TOML, double tampon | — |
| Historique des ajustements auto (lot 2) | `/var/lib/secubox/mail/` | horodaté, avant/après | — |
| Décisions de sécurité | `/var/log/secubox/audit.log` | append-only, sans adresse en clair | — |
| Indicateurs partagés (lot 4) | pairs du maillage | empreintes seulement | vieillissent |

**Prompt d'imagerie — figure 4 :**
> Cutaway diagram of a bank-style vault inside a glass container: shelves of small sealed capsules
> labelled with hash-like glyphs (never readable names), one golden key in a separate locked drawer
> labelled "clé", a ledger book chained to the wall labelled "audit — ajout seulement". Calm dark-blue
> palette with cyan highlights, technical vector illustration, French labels.

## 5. Frontières de confiance et menaces

| Menace | Parade en place | Parade à venir |
|---|---|---|
| En-tête de couleur forgé | rspamd retire avant tout test ; Postfix `header_checks` | — |
| Faux correspondant « connu » | vert exige authentification | réputation partagée (lot 4) |
| Usurpation d'un domaine de la box | violet | refus SMTP après observation |
| Usurpation d'un modérateur de liste d'annonces | annonces modérées d'office | couleur dans la modération (lot 5) |
| Abus de la page publique d'abonnement | débit limité, réponse identique, double opt-in | service public séparé non-root |
| Pièce malveillante | — (ClamAV sans base) | 3a signatures SBX, 3b base officielle via maillage |
| Dictionnaire d'adresses contre les affinités | HMAC à clé | — |
| API mail en root | entrées validées, `lxc-attach` en liste d'arguments | sortir les routes publiques vers un service dédié |

**Prompt d'imagerie — figure 5 :**
> A layered fortress map seen from above: outer moat "HAProxy TLS 1.3", wall "sbxwaf", inner gate
> "nginx", keep "LXC mail". Small red arrows depict attacks (forged tag, fake friend, spoofed domain,
> malicious attachment) each stopped by a labelled shield at the appropriate layer; two grey dashed
> shields mark defences still to come. Dark night palette, cyan and violet accents, clean vector,
> French labels.

## 6. Le maillage (lots 3b et 4)

```
 gk2 (mémoire juste)                         box mieux dotée (à choisir)
 ┌───────────────┐   empreinte de pièce   ┌──────────────────────────┐
 │ rspamd + Clam │ ─────────────────────▶ │ ClamAV base officielle   │
 │ base SBX      │ ◀── verdict (caché) ── │                          │
 │               │ ── pièce chiffrée ───▶ │ (seulement si inconnue)  │
 └──────┬────────┘                        └──────────────────────────┘
        │ indicateurs (empreintes expéditeur/domaine/IP/pièce + couleur + date)
        ▼
  gk1, gk6, gk7 … (poids moindre qu'un constat local, vieillissement)
```

**Prompt d'imagerie — figure 6 :**
> A constellation of five small glowing appliances connected by thin cyan threads over a dark map.
> One small appliance passes a tiny fingerprint card to a larger, more powerful appliance which
> returns a coloured verdict light. Between all nodes, small violet and red signal flares travel as
> fingerprints, never as letters. Elegant network illustration, dark navy, French captions "empreinte",
> "verdict", "réputation partagée".

## 7. Les deux interfaces

- **Administrateur** (Aurora sombre, onglet « Couleurs ») : bandeau d'observation, barre empilée des six
  couleurs, six cartes avec mini-histogrammes 7 jours, derniers messages colorés avec raison, seuils
  (et, lot 2, politique par couleur, historique des ajustements automatiques, interrupteur « figer »).
- **Utilisateur** (« Mon courrier », clair, mobile) : résumé en une phrase, fine barre de couleurs,
  correspondants de confiance, quatre règles à interrupteur.

Maquette : https://claude.ai/artifact/5rTJmPq5XBeBHsUDHLdB9P

**Prompt d'imagerie — figure 7 :**
> Two device screens side by side: left, a dark navy admin dashboard with a stacked rainbow bar of six
> colours, six small stat cards with tiny bar charts, a table with coloured dots; right, a light phone
> screen titled "Mon courrier" with a thin colour bar, rounded contact chips and four toggle switches.
> Realistic product mock-up, soft shadows, French interface text, no brand logos.

## 8. Ce qui reste ouvert

- Mesure réelle des couleurs avant de durcir quoi que ce soit (refus SMTP du violet).
- Connexion propre aux utilisateurs de la messagerie pour « Mon courrier » (sinon passage admin d'abord).
- Choix de la box pour la base ClamAV officielle (mesure de RAM au lancement du lot 3b).
- Sortie des routes publiques des listes hors de l'API root.
