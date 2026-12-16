// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
//
// SecuBox-Deb :: toolbox-ng :: sbxwaf — host-native reverse-proxy skeleton
//
// Phase 0 Task 1.1: skeleton binary with flags, CA load, route-lookup stub,
// and an HTTP handler that reverse-proxies mapped hosts and stamps
// X-SecuBox-WAF: inspected on every response.
//
// Task 1.2: wired the real Routes loader (LoadRoutes / *Routes) so --routes
// parses haproxy-routes.json and the handler uses cached per-backend
// *httputil.ReverseProxy instances (no per-request allocation).
//
// Task 3.2: graduated WARNING/BAN responses + threat log.
//   - Server gains ban *Ban and threatLog *ThreatLog fields.
//   - On a WAF hit: ban.Record(clientIP, now) → if banned → writeBan + log
//     "banned"; else → writeWarning + log "warning".
//   - threatLog is set by main() via NewThreatLog(--threat-log path).
//     banned, guarded by nil-check so the field is entirely optional.
//
// Design decision — Server struct:
//   - ca        *forge.CA          wired from --ca-cert/--ca-key (lazy: nil when
//     flags are empty, so tests don't need PEM files)
//   - routes    *Routes            hot-reload map; nil when --routes is empty
//   - routeLookup func(host)(ip,port,ok) — set to routes.Lookup in main(), or
//     injected directly by tests
//   - upstreamTimeout time.Duration
//   - ban       *Ban               sliding-window ban state; NewBan(300s,3) in main()
//   - threatLog *ThreatLog         append-only JSON threat log; NewThreatLog in main()
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/CyberMind-FR/secubox-deb/secubox-toolbox-ng/internal/actor/emit"
	"github.com/CyberMind-FR/secubox-deb/secubox-toolbox-ng/internal/forge"
	"github.com/CyberMind-FR/secubox-deb/secubox-toolbox-ng/internal/reload"
	"github.com/CyberMind-FR/secubox-deb/secubox-toolbox-ng/internal/reseau"
	"golang.org/x/net/http/httpguts"
)

// isWebSocketUpgrade reports whether r is a WebSocket handshake, using the same
// header semantics as net/http/httputil.ReverseProxy: the Connection header must
// contain the "Upgrade" token (comma list, case-insensitive) AND Upgrade must be
// "websocket". #796 — we must NOT rewrite Connection on these requests, or the
// ReverseProxy stops tunnelling the WebSocket.
func isWebSocketUpgrade(h http.Header) bool {
	return httpguts.HeaderValuesContainsToken(h["Connection"], "Upgrade") &&
		strings.EqualFold(h.Get("Upgrade"), "websocket")
}

// upstreamErrorCode maps a round-trip error to the appropriate HTTP error code,
// mirroring the Python error() hook logic (~line 1106):
//   - net.Error with Timeout() → 504 Gateway Timeout
//   - connection refused / dial failure → 502 Bad Gateway
//   - all other errors → 503 Service Unavailable
func upstreamErrorCode(err error) int {
	if ne, ok := err.(net.Error); ok && ne.Timeout() {
		return http.StatusGatewayTimeout // 504
	}
	msg := err.Error()
	if strings.Contains(msg, "connection refused") || strings.Contains(msg, "dial") {
		return http.StatusBadGateway // 502
	}
	return http.StatusServiceUnavailable // 503
}

// Server is the sbxwaf reverse-proxy core.
type Server struct {
	// mesures : l'échelle de réponse d'Actor Intelligence (délai, défi, tarpit, ban) appliquée aux requêtes (#2274). nil = désactivée.
	mesures *MesuresWAF
	// defiCalcul : défi de calcul par vhost et par chemin (#4021, defi_calcul.go). nil = désactivé.
	defiCalcul *DefiCalcul
	// rotation : détecteur de campagnes à rotation web (#3919, rotation.go). nil = désactivé (--rotation off). Un SEUL processus doit le porter : les preuves
	// d'un visiteur réparties entre plusieurs processus seraient perdues.
	rotation *Rotation
	// volume : compteurs de volume à fenêtres glissantes (#4083, volume.go). nil = désactivé (--volume off). Mode propose : journal seulement.
	volume *Volume

	// ca holds the loaded forging CA. May be nil when --ca-cert/--ca-key are not
	// provided (tests, non-TLS deployments).
	ca *forge.CA

	// routes is the hot-reloadable route map loaded from --routes.
	// Nil when --routes is empty (dev mode / no routes file).
	routes *Routes

	// routeLookup resolves a bare hostname (no port) to a backend ip:port.
	// Returns ok=false for unmapped hosts (→ 421).
	// In main(), set to routes.Lookup when routes != nil; tests can inject
	// a custom closure directly.
	routeLookup func(host string) (ip string, port int, ok bool)

	// upstreamTimeout is the per-request dial+response timeout for the
	// reverse-proxy transport.
	upstreamTimeout time.Duration

	// transport is the shared *http.Transport used by all reverse-proxy
	// instances.  Constructed in main() BEFORE LoadRoutes so that startup-built
	// proxies use the same tuned pool.  When nil, handler() creates a local
	// transport from upstreamTimeout (backwards-compat for test-only Servers
	// that don't inject a transport).
	transport http.RoundTripper

	// rules is the hot-reloadable WAF rule set loaded from --rules.
	// Nil when --rules is empty (pass-through mode, no inspection).
	// Wired in main() via LoadRules; tests can inject directly.
	rules *Rules

	// ban tracks per-IP threat hit counts in a sliding window.
	// Wired in main() via NewBan(300s, 3); tests can inject directly.
	// Nil means no ban tracking (legacy: plain 403 on WAF hit).
	ban *Ban

	// escalateBan counts hits on `escalate`-mode categories in a SEPARATE
	// sliding window (long, e.g. 24h) from `ban`. escalate observes (passes,
	// logs "detect") until this counter says banned, then bans via nftBan.
	// Nil means escalate behaves like detect (observe, never ban).
	escalateBan *Ban

	// escalateFenetre : fenêtre des compteurs escalate PAR CATÉGORIE (#3732),
	// créés à la demande quand une catégorie porte "ban_seuil". Zéro = 24 h.
	escalateFenetre time.Duration
	escalateCats    map[string]*Ban
	escalateCatsMu  sync.Mutex

	// threatLog appends one JSON line per WAF hit to the threats log file.
	// Wired in main() via NewThreatLog(--threat-log); tests can inject.
	// Nil means no threat logging.
	threatLog *ThreatLog

	// publics (#4157) : fichiers publics par défaut, traçage des IA et
	// contournements de robots.txt. Nil = rien de tout cela.
	publics *Publics

	// hostAnomaly active la détection d'anomalie d'hôte (#1070, phase A) : un
	// Host non routé (vide / IP brute / DGA / nom inconnu) est journalisé et
	// sanctionné au lieu d'un simple 421 muet. Kill-switch --host-anomaly.
	hostAnomaly bool

	// leurre sert des réponses plausibles et INERTES aux hôtes non routés
	// (#1290) — apprentissage seul, jamais de sanction. Nil ou inactif → le
	// 421 d'origine est conservé, ce qui reste le comportement par défaut.
	leurre *LeurreHTTP

	// isoles : adresses mises en quarantaine par secubox-garde (#3800). Un
	// hôte non routé demandé par l'une d'elles reçoit la page d'explication
	// au lieu du 421, sans compter comme anomalie. Nil = désactivé.
	isoles *ListeIsoles

	// leurresIP : adresses redirigées vers le théâtre par le geste `leurre`
	// de SecuBox AI (#3723), et le leurre qui leur répond (toujours armé).
	// Nil = désactivé.
	leurresIP *ListeLeurres
	// decors : imitation statique du service par nom d'hôte pour une adresse détournée (#4096, decor.go). nil = théâtre seul.
	decors         *Decors
	leurreIP       *LeurreHTTP
	journalLeurres *JournalLeurres

	// nftBan est le ban nft NATIF (#1070, phase B) — set nft à timeout géré par
	// le WAF lui-même. Nil = backend désactivé (nft
	// indisponible / droits manquants) : aucun ban natif posé.
	nftBan *NftBanner

	// ja4Header est l'en-tête de confiance où HAProxy dépose l'empreinte TLS JA4
	// (#1070, phase E). Vide = pas de JA4. HAProxy DOIT le réécrire (set-header)
	// pour qu'un client ne puisse pas le forger.
	ja4Header string

	// vhostProfiles porte les règles adaptatives par vhost (#1080, phase G) :
	// une empreinte de reconnaissance (scanners / recon_crawler /
	// product_absent_probes) légitime À L'INTÉRIEUR du service d'un vhost est
	// supprimée POUR ce vhost seulement. Nil = phase G désactivée (opt-in via
	// --vhost-profiles) ; la détection Phase F reste alors strictement inchangée.
	vhostProfiles *VhostProfiles
	// vhostProfilesWatch (#3741) : relecture à chaud de vhost_profiles.json
	// (php_hotes coché depuis la page Modes). Nil = pas de fichier.
	vhostProfilesWatch *reload.Watcher

	// maxBodyInspect is the per-request body inspection cap in bytes.
	// Only the first maxBodyInspect bytes of the request body are passed to
	// Rules.Match; the remainder is streamed to the upstream uninspected.
	// Payloads injected beyond this offset will NOT be detected — this is a
	// documented parity gap vs the Python WAF (full-body scan).
	// Set from --max-body-inspect; defaults to defaultMaxBodyInspect (1 MiB).
	// When a body exceeds the cap an AUDIT log line is emitted (action:
	// "body-inspect-truncated") so truncation events are operator-visible.
	maxBodyInspect int64

	// capturesMultipart borne les captures multipart simultanées (#3257) : un
	// jeton par capture, pris sans attendre, rendu après l'analyse. main()
	// pose capturesMultipartMax ; nil = pas de limite (tests). Plein : pas de
	// capture, une ligne « capture-concurrence », la requête suit son cours.
	capturesMultipart chan struct{}
	// capturesUrlencoded : idem pour les corps urlencoded des vhosts PHP
	// (#3273, R-W7), sémaphore à part de capturesUrlencodedMax jetons.
	capturesUrlencoded chan struct{}
	// concurrence limite le débit des lignes capture-concurrence (passe
	// finale M1) : une par seconde et par genre, suppressions comptées.
	concurrence limiteurConcurrence
	// appelsFederes compte, par IP, les partages fédérés anonymes (#3273,
	// R-NC1). nil = EntreePHP.AppelsFederes reste 0 (tests).
	appelsFederes *compteurFenetre

	// trustedHosts is the set of hostnames that bypass WAF inspection entirely.
	// Mirrors Python check_request whitelist (secubox_waf.py:761-763):
	// git.gk2.secubox.in, git.secubox.in, admin.gk2.secubox.in, 10.100.0.1:9080.
	// Gitea push payloads and admin panel forms routinely contain content that
	// would trip WAF rules — this skip prevents false-positive bans on internal
	// services. Configurable via --waf-skip-hosts.
	trustedHosts map[string]struct{}

	// skipBodyHosts : hotes dont le CORPS n'est pas inspecte, chemin, requete
	// et UA restant pleinement inspectes, regles bloquantes comprises (#1027).
	//
	// POURQUOI CE MECANISME EXISTE. Le point de depot public a ete refuse en
	// 403 sur un envoi legitime : une regle LFI a file sur les octets
	// COMPRESSES d'une archive. Dans un mebioctet de donnees compressees, une
	// sequence ressemblant a `../` finit par apparaitre par hasard.
	//
	// INSPECTER UN CORPS OPAQUE NE PROTEGE DE RIEN. Une archive, une image,
	// une video ne sont pas du texte : y chercher des motifs textuels ne peut
	// produire que des faux positifs. Le corps est donc saute LA OU IL
	// N'APPRENAIT RIEN, et nulle part ailleurs.
	//
	// CE N'EST PAS UN CONTOURNEMENT DU WAF. La requete traverse toujours
	// sbxwaf : routage, reveil a la demande, journal des menaces.
	// Seule la lecture d'octets opaques est levee. Un `waf_bypass` HAProxy,
	// lui, ferait sortir la requete de la chaine entiere.
	skipBodyHosts map[string]struct{}

	// cookieAudit is the Task 5.1 RGPD Set-Cookie ledger.
	// When non-nil, ModifyResponse calls Record for every upstream response.
	// Nil means auditing is disabled (--cookie-audit-log="").
	cookieAudit *CookieAudit

	// mediaCache is the Task 6.1 response media cache.
	// When non-nil, GET requests are served from cache on a hit (bypassing
	// the upstream); cacheable responses on a miss are stored after proxying.
	// Nil means caching is disabled (--media-cache-dir="").
	mediaCache *MediaCache

	// visits is the #747 non-attacker visit-statistics aggregator. When non-nil,
	// every LEGITIMATE (non-blocked, non-misdirected) response is tallied by
	// client-type / OS / vhost / status / top-IP and flushed to a JSON snapshot
	// the WAF API geo-maps for the dashboard Visits panel. Nil disables it.
	visits *VisitStats

	// accesDirect (#4529) : journal d'accès au format secubox-hosts.log des
	// requêtes relayées vers un amont qui n'est pas le nginx local. Nil = coupé.
	accesDirect *AccesDirect

	// widgetHosts are the first-party host suffixes (gk2.secubox.in, …) into whose
	// HTML responses the WAF injects the SecuBox health banner (#747). Empty
	// disables injection. Set from --widget-hosts.
	widgetHosts []string
	// leurreBan : un hit sur le leurre bannit dès le premier coup, durée graduée (#2238). Faux par défaut.
	leurreBan bool
	// protegees : adresses/plages jamais bannies automatiquement (box, Freebox, maillage) — valent aussi pour le ban de leurre.
	protegees []*net.IPNet
	// widgetExclude : applications TIERCES dont on n'injecte pas le HTML. Elles
	// restent inspectees et protegees — seul le bandeau s'arrete. Voir
	// widgetExcluded() pour le detail.
	widgetExclude []string

	// bannerOrigin is the canonical Hub origin (absolute, e.g.
	// https://admin.gk2.secubox.in) the injected health-banner loads its asset +
	// metrics APIs from (CDN-injected mode). Empty disables injection.
	bannerOrigin string

	// onDemand is the SecuBox scale-to-zero (#896) hot-reloadable set of
	// on-demand vhosts, loaded from --on-demand-vhosts. Nil disables the
	// feature entirely: an unmapped host always gets 421, exactly as before.
	onDemand *OnDemand

	// hotesLocaux (#4781) : hôtes réservés au réseau local et au maillage
	// (hotes-locaux.json, relu à chaud). Une requête vers l'un d'eux depuis une
	// adresse non privée reçoit 403. Nil ou fichier absent : rien de réservé.
	hotesLocaux *OnDemand

	// vhostSignals is the #896 Task 15 per-vhost last-request/active-conns
	// emitter the profiles-side sleeper reads to decide idleness. Nil
	// disables it entirely (--vhost-signals=""). Only ever Begin/End'd for
	// on-demand vhosts (see the handler() call site) — recording every
	// public vhost is unnecessary (the sleeper only cares about the
	// on-demand set) and would defeat the "map stays tiny" property.
	vhostSignals *VhostSignals

	// wakerSocket overrides the unix socket path dialled by wakerProxy().
	// Empty means the production default (see wakerproxy.go's
	// defaultWakerSocket). Tests inject a stub socket path here.
	wakerSocket string

	// wakerProxyOnce/wakerProxyInst cache the *httputil.ReverseProxy built by
	// wakerProxy() — built once per Server instance, reused for every
	// on-demand request afterwards (never per-request allocation).
	wakerProxyOnce sync.Once
	wakerProxyInst *httputil.ReverseProxy
}

// handler returns an http.Handler that:
//  1. Calls routes.Maybe() (hot-reload check) if routes is set.
//  2. Strips the port from req.Host and calls routeLookup.
//  3. Returns 421 Misdirected Request for unmapped hosts.
//  4. Uses the cached *httputil.ReverseProxy from Routes (no per-request
//     allocation) when routes is set; falls back to a freshly-built proxy for
//     test-injected routeLookup closures that bypass Routes.
//  5. Adds X-SecuBox-WAF: inspected to every proxied response.
//  6. (Task 2.2) When rules != nil, inspects the request before proxying:
//     - Computes clientIP (XFF when peer is a trusted proxy, else peer).
//     - Skips inspection for private/RFC1918 CIDRs (privateCIDR).
//     - Skips inspection for static assets and health/status paths (staticAsset).
//     - Skips inspection for NC mobile-auth paths (ncBypass).
//     - Reads up to maxBodyInspect bytes for inspection; restores the FULL
//     body (prefix + remaining stream via io.MultiReader) so the upstream
//     proxy always receives every byte intact — no truncation.
//     - On WAF hit: returns 403 Forbidden (Task 3.2 refines to WARNING/BAN).
//     - Adds Connection: close to upstream requests (#496).
func (s *Server) handler() http.Handler {
	// Use the shared transport injected at construction time (main() builds it
	// before LoadRoutes so startup proxies already reference it).  Fall back to
	// a fresh local transport for test Servers that don't inject one.
	transport := s.transport
	if transport == nil {
		timeout := s.upstreamTimeout
		if timeout == 0 {
			timeout = 10 * time.Second
		}
		transport = &http.Transport{
			DialContext: (&net.Dialer{
				Timeout: timeout,
			}).DialContext,
			ResponseHeaderTimeout: timeout,
		}
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// #747 — wrap the writer so we can tally the visit's final status. The
		// defer records every LEGITIMATE response (excludes the WAF-block 403 and
		// the unmapped-host 421) into the visit-stats aggregator.
		var visitHost string
		// viaWaker is set when this request is reverse-proxied to the on-demand
		// waker splash (#896) instead of a real backend. The waker's response
		// (typically 503 while it wakes the service) is no more a "legitimate
		// visit" than the 403/421 it stands in for — it must not be tallied
		// into the visit-stats aggregator.
		var viaWaker bool
		// relaye : le corps a été confié au proxy (#3257). Posé juste avant les
		// deux proxy.ServeHTTP ; la capture multipart n'analyse que dans ce cas.
		var relaye bool
		// leurreIP : réponse du théâtre à une adresse leurrée (#3723), pas une visite.
		var leurreIP bool
		if s.visits != nil {
			sr := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
			w = sr
			defer func() {
				if !viaWaker && !leurreIP && sr.status != http.StatusForbidden && sr.status != http.StatusMisdirectedRequest {
					s.visits.Record(visitHost, r.UserAgent(), clientIP(r), sr.status)
				}
			}()
		}

		// #4529 : amont résolu plus bas ; la ligne n'est écrite que si la requête
		// a bien été confiée au proxy (relaye) et que l'amont n'est pas nginx.
		var amontIP string
		var amontPort int
		if s.accesDirect != nil {
			ar := &accesRecorder{ResponseWriter: w}
			w = ar
			debut := time.Now()
			defer func() {
				if relaye && s.accesDirect.Direct(amontIP, amontPort) {
					s.accesDirect.Noter(r.Host, clientIP(r), r, ar.statut, ar.octets, debut)
				}
			}()
		}

		// Hot-reload check: stat the routes file and swap the map if mtime changed.
		// Cheap when nothing changed (throttle=0 means one stat per call, but stat
		// is O(1) and not on the inner response path).
		if s.routes != nil {
			s.routes.Maybe()
		}
		// Same for the rules file: an operator flipping a category to detect (or
		// editing any rule) must take effect without restarting the WAF that
		// fronts every vhost. Match takes an RLock, Apply takes the Lock — the
		// swap is race-safe (go test -race clean). Same one-stat cost as routes.
		if s.rules != nil {
			s.rules.Maybe()
		}
		if s.vhostProfilesWatch != nil {
			s.vhostProfilesWatch.Maybe()
		}
		s.publics.Relire() // #4159 : publics.toml et modèles relus à chaud (nil-safe)
		// #896: same hot-reload check for the on-demand vhosts set — an operator
		// flipping a service to/from on-demand must take effect without
		// restarting the WAF. Same one-stat cost as routes/rules.
		if s.onDemand != nil {
			s.onDemand.Maybe()
		}
		s.hotesLocaux.Maybe() // #4781 (nil-safe)
		// #3919 : une preuve de navigateur se retient sur TOUTE requête non privée (routée ou non, inspectée ou non), AVANT toute sortie anticipée (mesures, leurre, réveil, refus).
		cheminBrut := r.URL.RawPath
		if cheminBrut == "" {
			cheminBrut = r.URL.Path
		}
		var candidat *rotCandidat
		preuve := false
		if s.rotation != nil {
			if preuve = preuveNavigateur(cheminBrut, r.Header); preuve {
				if cip := clientIP(r); !privateCIDR(cip) {
					s.rotation.NoterPreuve(cip, time.Now())
				}
			}
		}

		// Échelle de réponse (#2274) : l'adresse sous mesure est ralentie, défiée, retenue ou refusée AVANT toute autre inspection.
		if s.mesures != nil && s.mesures.Intercepte(w, r) {
			return
		}

		// Strip port from Host header to get the bare hostname for lookup.
		host, _, err := net.SplitHostPort(r.Host)
		if err != nil {
			// No port present — use the Host value directly.
			host = r.Host
		}
		host = strings.ToLower(strings.TrimSpace(host))
		visitHost = host

		// #4781 : administration réservée au LAN et au maillage. Avant le leurre,
		// le routage et toute inspection ; adresse illisible = refus (ferme). Les
		// défis ACME HTTP-01 passent : un renouvellement de certificat vient d'Internet.
		if refuserHoteLocal(s.hotesLocaux, host, clientIP(r)) && !strings.HasPrefix(r.URL.Path, "/.well-known/acme-challenge/") {
			servirReserveLocal(w)
			return
		}

		// #3723 : adresse redirigée vers le théâtre par le geste `leurre`. Avant le
		// routage et toute inspection : jamais le vhost réel, quel que soit l'hôte,
		// et ni marque revenue, ni anomalie, ni règle, ni ban pour cette requête.
		// Les isolés de secubox-garde (LAN) n'y sont jamais : la liste est publique.
		if cip := clientIP(r); cip != "" {
			if _, leurree := s.leurresIP.Cherche(cip); leurree {
				leurreIP = true
				s.servirLeurreIP(w, r, host, cip)
				return
			}
		}

		s.surMarqueRevenue(r) // une marque du leurre rejouée vers un service réel : bannie (#2240)

		ip, port, ok := s.routeLookup(host)
		amontIP, amontPort = ip, port
		if !ok {
			// #896 scale-to-zero: a known on-demand vhost with no live route
			// (the sleeper stopped it) is reverse-proxied to the waker splash
			// instead of getting a 421 — the vhost is real, just asleep.
			if s.onDemand != nil && s.onDemand.Contains(host) {
				viaWaker = true
				s.wakerProxy().ServeHTTP(w, r)
				return
			}
			// #1070 phase A : un hôte non routé est un signal scanner — on le
			// journalise et on le sanctionne AVANT de répondre. recordHostAnomaly
			// n'écrit rien : la réponse reste un 421 (ne rien divulguer).
			// LE LEURRE SERT D'ABORD, LE JOURNAL ENSUITE — pour que l'entrée
			// porte ce qui a été semé. L'inverse journaliserait l'anomalie
			// sans jamais dire quelle marque est partie avec le visiteur.
			// #3800 : appareil isolé par secubox-garde — son DNS renvoie la box
			// pour tout nom. Ce n'est pas un scanner : page d'explication, et
			// ni anomalie ni ban pour cette requête.
			if cip := clientIP(r); cip != "" {
				if e, isole := s.isoles.Cherche(cip); isole {
					s.isoles.Trace(cip, host)
					writeIsole(w, e, r.Header.Get("Accept-Language"))
					return
				}
			}
			var famServie, aleaSeme string
			var marquesRejouees []string
			// LEURRE (#1290). On est ici dans l'espace NON ROUTÉ : aucun
			// service réel n'est en jeu, et le scanner est détourné du vrai.
			// S'il est armé, on répond par un contenu plausible et inerte au
			// lieu du 421 — un 421 coupe la conversation juste avant qu'elle
			// devienne informative, et c'est la SUITE des sondes qui trahit
			// l'outil. On n'agit toujours pas : on observe et on marque.
			// PREMIÈRE PARTIE EXEMPTÉE, ET LA LEÇON EST DÉJÀ PAYÉE. Un nom à
			// nous qu'on n'a pas câblé (l'appli Nextcloud sur un alias oublié)
			// n'est pas un scanner : c'est un de nos utilisateurs. Lui servir
			// un faux « site en cours de configuration » le laisserait croire
			// que son service existe et qu'il est cassé — pire qu'un 421, qui
			// au moins ne ment pas. Même exemption que pour le ban (#1266).
			// LE LAN N'EST JAMAIS LEURRÉ, et ce n'est pas une précaution
			// théorique : dès l'armement, le leurre a répondu 200 à nos
			// PROPRES sondes de santé (`/api/v1/waf/health` depuis 10.10.0.1,
			// avec un Host non routé). Un prober interne aurait conclu qu'un
			// service est vivant alors qu'il n'existe pas — le leurre se
			// serait mis à mentir à sa propre box.
			//
			// Même règle que pour le ban : une adresse privée n'est pas un
			// scanner externe, c'est nous.
			leurreServi := false
			if !privateCIDR(clientIP(r)) && !estPremierePartie(host, s.widgetHosts) {
				if servi, f, a, m := s.leurre.Sert(w, r, host); servi {
					leurreServi, famServie, aleaSeme, marquesRejouees = true, string(f), a, m
				}
			}
			if s.hostAnomaly {
				s.recordHostAnomalyAvecLeurre(r, host, famServie, aleaSeme, marquesRejouees)
			}
			if leurreServi {
				return
			}
			// #789: styled page instead of http.Error's bare text. The two
			// sides are complementary — the on-demand check decides WHETHER
			// this is a real 421, and this decides how it LOOKS. Keeping only
			// one would either wake nothing or hand the visitor a raw string.
			writeMisdirected(w, host)
			return
		}

		// Use the cached proxy from Routes when available (Task 1.2 perf goal:
		// no per-request *httputil.ReverseProxy allocation).
		var proxy *httputil.ReverseProxy
		if s.routes != nil {
			proxy = s.routes.ProxyFor(host)
		}
		if proxy == nil {
			// Fallback: tests that inject routeLookup without a *Routes, or a
			// race between Maybe() reload and ProxyFor (new entry not yet cached).
			target := &url.URL{
				Scheme: "http",
				Host:   net.JoinHostPort(ip, strconv.Itoa(port)),
			}
			proxy = httputil.NewSingleHostReverseProxy(target)
			proxy.Transport = transport
			proxy.ModifyResponse = func(resp *http.Response) error {
				resp.Header.Set("X-SecuBox-WAF", "inspected")
				// Task 5.1: record Set-Cookie to RGPD ledger when enabled.
				// host is bound per-request (outer HandlerFunc scope).
				if ca := s.cookieAudit; ca != nil {
					ca.Record(host, resp.Request, resp)
				}
				// #4157 : défaut servi sur 404 d'un fichier public, AVANT le leurre.
				if s.publics.Remplacer(resp) {
					return nil
				}
				// #1290 — RÉPERTOIRE INEXISTANT : un 404 du vhost réel sur un
				// chemin-appât devient un leurre. On n'agit qu'APRÈS la réponse
				// du service : aucun chemin légitime ne peut être masqué, et
				// aucune requête n'est détournée de son backend.
				if s.leurre.LeurrerLe404(resp) {
					return nil // le widget n'a rien à faire sur un leurre
				}
				// #747: inject the SecuBox health/visit widget on first-party HTML.
				if !amontDuMaillage(ip) { // #1725 : la page d'un autre nœud
					applyWidget(resp, host, s.bannerOrigin, s.widgetHosts, s.widgetExclude)
				}
				return nil
			}
			proxy.ErrorHandler = func(w http.ResponseWriter, r *http.Request, err error) {
				// Task 7.1: themed error pages — mirror the Python error() hook mapping.
				// Timeout → 504, connection refused → 502, other → 503.
				code := upstreamErrorCode(err)
				reqHost := r.Host
				if bare, _, e := net.SplitHostPort(reqHost); e == nil {
					reqHost = bare
				}
				reqHost = strings.ToLower(strings.TrimSpace(reqHost))
				// #746: an on-demand vhost whose upstream refuses the
				// connection is asleep, not broken — hand it to the waker
				// instead of a 502 nothing will ever resolve. Same hook the
				// cached proxies in routes.go call.
				if s.wakeUpstreamFailure(w, r, code, reqHost) {
					return
				}
				writeErrorPage(w, code, reqHost)
			}
		}

		// Task 2.2 — Request inspection.
		// Only when rules are loaded; otherwise pass through unconditionally.
		if s.rules != nil {
			// Add Connection: close to upstream requests (#496, mirrors Python) —
			// but NEVER on a WebSocket upgrade: that would clobber Connection:
			// Upgrade and stop httputil.ReverseProxy from tunnelling the WS,
			// turning wss:// vhosts into a plain GET → 404/1006 (#796).
			if !isWebSocketUpgrade(r.Header) {
				r.Header.Set("Connection", "close")
			}

			ip := clientIP(r)
			// Determine the path for skip-list checks. Use RawPath when available
			// (Go only sets it when the path contains percent-encoded chars that
			// differ from the decoded form), falling back to Path. This ensures
			// we pass the still-encoded path to staticAsset/ncBypass (which do
			// lowercasing but do not need decoded content for suffix/contains checks).
			rawPath := r.URL.RawPath
			if rawPath == "" {
				rawPath = r.URL.Path
			}

			// Anti-robots par vhost (#1216). Placé ICI, avant la liste de
			// contournement de la détection, et c'est délibéré : ce n'est pas
			// une décision de menace mais de CHARGE. Un vhost coché refuse les
			// robots même s'il est « de confiance » pour la détection, sinon
			// la case serait cochée sans rien faire — un mensonge silencieux.
			//
			// Seule exemption : un client du réseau local. Les sondes internes
			// et les clients de la maison ne sont jamais refusés ; le parcours
			// qu'on veut arrêter vient du dehors.
			if !privateCIDR(ip) {
				if nom, refuse := s.vhostProfiles.doitRefuserRobot(r.Host, rawPath, r.Header.Get("User-Agent")); refuse {
					if s.threatLog != nil {
						s.threatLog.Record(ThreatRecord{
							ClientIP: ip,
							Host:     r.Host,
							Method:   r.Method,
							Path:     rawPath,
							Category: "robots",
							Severity: "info",
							Action:   "robot",
							UA:       r.Header.Get("User-Agent"),
							Tool:     nom,
							JA4:      s.lireJA4(r),
						})
					}
					refuserRobot(w, nom)
					return
				}
				// #4157 : traçage des IA et contournements de robots.txt —
				// observation seule, la requête continue.
				if s.publics != nil {
					s.publics.Observer(r, ip, s.lireJA4(r))
				}
			}

			// PHP2SHELL (#3257, #3273) : entrée PHP d'un vhost PHP, et capture
			// EN FLUX de son corps multipart ou urlencoded. Placée AVANT la
			// liste de contournement, et c'est délibéré : PHP analyse le corps
			// avant d'exécuter le script, donc ncBypass, les chemins
			// « statiques » et les hôtes de confiance ne protègent de rien ici
			// (spécification § 8, point 3). TOUS les clients sont analysés,
			// réseau local et 127.0.0.1 compris (ruling R12) : en detect
			// l'exemption ne protégeait de rien (une adresse privée est
			// journalisée « local » et n'est jamais émise vers actord), et elle
			// aveuglait les vhosts .onion (Tor arrive en 127.0.0.1). Sans
			// signature structurelle chargée et active, ni entrée ni capture
			// (I2a) : `"enabled": false` est un vrai retour arrière à chaud.
			// Aucun octet n'est retenu avant le relais : le proxy lit le corps,
			// la capture en copie le début, l'analyse tombe dans le defer, après
			// la réponse. Le multipart reste « binaire » pour les regex.
			// Coût sur chaque requête de chaque vhost (passe finale I1) : un
			// RLock pour les indicateurs calculés au chargement des règles,
			// puis le verdict PHP de l'hôte, mémorisé (aucune regex au-delà
			// du premier passage d'un hôte).
			if ind := s.rules.indicateurs(); ind.structurelles {
				if service, php := s.vhostProfiles.servicePHP(r.Host); php {
					// ja4 et tool : calculés à l'écriture d'une ligne seulement.
					rm := requeteMultipart{ip: ip, host: r.Host, method: r.Method, path: rawPath,
						ua: r.Header.Get("User-Agent"), contentType: r.Header.Get("Content-Type"),
						entetes: r.Header}
					// Chemin WebDAV masqué dès ici (R-W9, R-W11 M5) : ni uid ni
					// nom de fichier dans aucune ligne (capture-concurrence
					// comprise) ni dans le message de panique de l'analyse.
					if masque, ok := cheminJournalNextcloud(r.URL.Path); ok {
						rm.path = masque
					}
					e := s.nouvelleEntreePHP(r, service)
					genre, plafond, jeton := s.corpsACapturer(r, e, ind)
					sature := corpsAucun
					if jeton && !s.prendreCapture(genre) {
						// Sémaphore plein : pas de capture ; les contrôles
						// sans corps restent évalués. La ligne d'état est
						// écrite par l'analyse, APRÈS la réponse et sous son
						// recover, débit limité (passe finale M1) : rien
						// n'est calculé ici, en saturation donc sous attaque.
						sature = genre
						genre, jeton = corpsAucun, false
					}
					var capt *captureCorps
					if genre != corpsAucun {
						capt = nouvelleCapture(r.Body, plafond, r.ContentLength)
						r.Body = capt
					}
					// L'analyse n'a lieu que si le corps a été confié au proxy
					// (relaye, posé juste avant les deux proxy.ServeHTTP). Une
					// sortie anticipée (403, ban par escalade, réponse du cache
					// média) fige la capture et rend le jeton, sans analyse ni
					// ligne : avec un Content-Type que corpsBinaire tient pour du
					// texte, le chemin texte a pu en lire la fenêtre (lus > 0)
					// alors que le backend n'a jamais rien reçu. La fermeture lit
					// relaye au retour du gestionnaire, pas ici.
					defer func() { s.analyserRequetePHP(capt, genre, e, rm, relaye, jeton, sature) }()
				}
			}

			// Static-asset PATHS are NOT fully skipped: a scanner probing a
			// static-extension path (e.g. /global-protect/.../bootstrap.min.css on
			// a box with no PAN-OS) must still be fingerprinted. On a static asset
			// we run only detect/escalate categories on path+query+ua (no body);
			// block categories stay skipped so a legit asset is never newly blocked
			// (preserves the old fast-path's zero-FP property — see
			// TestInspectStaticAssetSkip). Private-IP / NC-bypass / trusted-host
			// remain FULL skips (LAN + NC mobile tokens are never fingerprinted).
			skip := privateCIDR(ip) || ncBypass(rawPath)

			if !skip && s.isTrustedHost(r.Host) {
				skip = true
			}

			isStatic := staticAsset(rawPath)

			// #3919 : détecteur de rotation — O(1), sans E/S ; jamais pour une adresse privée, le NC ni un hôte de confiance. Un candidat n'est jugé que si
			// sa page part en entier (plus bas, rotationServie) ; la preuve a déjà été notée plus haut.
			if !skip && s.rotation != nil {
				candidat = s.rotation.Observe(RotationRequete{IP: ip, UA: r.Header.Get("User-Agent"), JA4: s.lireJA4(r), Hote: host,
					Navigation: estNavigation(r.Method, rawPath, r.Header), Preuve: preuve}, time.Now())
			}
			// #4083 : compteurs de volume, mêmes exclusions que la rotation (privé, NC, hôte de confiance) ; plages protégées écartées dans Observer.
			if !skip {
				s.volume.Observer(ip, r.Header.Get("User-Agent"), host, rawPath)
			}

			if !skip {
				var bodyBytes []byte
				includeBlock := true
				// Un corps binaire n'est pas inspecte : les regles textuelles
				// n'y trouvent que des faux positifs. Voir corpsBinaire().
				binaire := corpsBinaire(r.Header.Get("Content-Type"))
				// CORPS OPAQUE : on ne le lit pas (#1027). Chemin, requete et UA
				// restent inspectes, regles bloquantes comprises — seule la
				// recherche de motifs textuels dans des octets qui n'en sont pas
				// est levee. Un depot d'archive etait refuse en 403 parce qu'une
				// regle LFI filait sur des octets compresses.
				sansCorps := s.isSkipBodyHost(r.Host)
				if sansCorps {
					// LE SAUT EST JOURNALISE. Une renonciation d'inspection qui
					// ne laisse aucune trace est indistinguable d'un defaut : le
					// jour ou l'on cherchera pourquoi un envoi n'a pas ete vu,
					// cette ligne sera la seule reponse.
					if s.threatLog != nil {
						s.threatLog.Record(ThreatRecord{
							ClientIP: ip,
							Host:     r.Host,
							Method:   r.Method,
							Path:     rawPath,
							Category: "body-inspect-skipped",
							Severity: "audit",
							Action:   "body-inspect-skipped",
							UA:       r.Header.Get("User-Agent"),
						})
					}
				} else if isStatic || binaire {
					// Fingerprint-only pass: detect/escalate on path+query+ua, no
					// body read, no block evaluation.
					//
					// Pour un corps binaire on garde en revanche l'evaluation
					// de blocage : chemin, parametres et user-agent restent
					// juges. Seul le CORPS est laisse de cote.
					includeBlock = binaire
				} else {
					// Read up to s.maxBodyInspect bytes for WAF inspection, then
					// restore the FULL body (prefix + remaining stream) so the
					// upstream proxy receives every byte intact. PARITY GAP: only
					// the first maxBodyInspect bytes are inspected; a payload
					// appended after that offset is NOT detected (see docs/CUTOVER.md).
					//
					// UNE FENÊTRE PLUS UN OCTET (#3257, A2). Lire exactement la
					// fenêtre ne distingue pas un corps qui la remplit pile d'un
					// corps plus long : le premier était déclaré tronqué. L'octet
					// de plus tranche. MatchDetail ne reçoit que la fenêtre ; le
					// backend reçoit tout (ce qui a été lu, puis le reste).
					// L'ERREUR DE LECTURE N'EST PLUS IGNORÉE : un client coupé
					// donnait un préfixe partiel jugé complet, sans trace.
					fenetre := s.fenetreCorps()
					if r.Body != nil {
						lu, errLecture := io.ReadAll(io.LimitReader(r.Body, fenetre+1))
						r.Body = io.NopCloser(io.MultiReader(bytes.NewReader(lu), r.Body))
						bodyBytes = lu
						if int64(len(bodyBytes)) > fenetre {
							bodyBytes = bodyBytes[:fenetre]
						}

						if int64(len(lu)) > fenetre || errLecture != nil {
							if s.threatLog != nil {
								s.threatLog.Record(ThreatRecord{
									ClientIP: ip,
									Host:     r.Host,
									Method:   r.Method,
									Path:     rawPath,
									Category: "body-inspect-truncated",
									Severity: "audit",
									Action:   "body-inspect-truncated",
									UA:       r.Header.Get("User-Agent"),
								})
							}
							suite := ""
							if errLecture != nil {
								suite = " err=" + errLecture.Error()
							}
							log.Printf("sbxwaf: AUDIT body-inspect-truncated host=%s path=%s ip=%s cap=%d%s",
								r.Host, rawPath, ip, fenetre, suite)
						}
					}
				}

				// `motif` PORTE L'IDENTIFIANT DE LA REGLE QUI A TOUCHE (#1313).
				// Le journal ecrivait `rule_id: ""` en dur : une ligne disait
				// « product_absent_probes » sans dire LEQUEL des motifs avait
				// decide. On ne pouvait donc pas savoir, en lisant le journal,
				// si un motif servait encore — c'est ce qui a laisse cinq
				// motifs CVE inertes sans que rien ne le signale (#1310).
				cat, sev, mode, motif, hit := s.rules.MatchDetail(
					r.Method,
					rawPath,
					r.URL.RawQuery,
					string(bodyBytes),
					r.Header.Get("User-Agent"),
					includeBlock,
					nil,
				)
				// Phase G (#1080) : règle adaptative par vhost. Une empreinte de
				// reconnaissance (scanners / recon_crawler / product_absent_probes)
				// qui touche un chemin LÉGITIME du service de ce vhost — clone git
				// chez gitea, /.well-known/ chez nextcloud… — est annulée POUR ce
				// vhost. Les catégories d'injection (sqli/xss/lfi/rce) ne sont
				// jamais dans la liste supprimable : elles bloquent partout.
				//
				// GARDE ANTI-CONTREBANDE : le premier-match a pu rendre une
				// catégorie supprimable ALORS que la même requête porte AUSSI une
				// injection (masquée par l'ordre des catégories). Avant de
				// supprimer, on ré-évalue en EXCLUANT les catégories supprimables :
				// si une vraie règle tire encore, ce n'est pas de la simple
				// reconnaissance légitime — on la traite au lieu de la laisser
				// passer. Sinon la requête n'était QUE légitime → on annule (pas de
				// ban, pas de report, pas de ligne de menace : le journal serait
				// inondé par chaque clone). Décision auditable par le fichier
				// déclaratif versionné.
				//
				// #3193 : un service peut ajouter SES catégories (livekit :
				// credential_harvest, jeton dans l'URL par protocole). La
				// ré-vérification exclut les catégories supprimables POUR CET
				// HÔTE seulement, jamais celles des autres services.
				if hit && s.vhostProfiles.doitSupprimer(r.Host, rawPath, cat) {
					c2, s2, m2, mo2, h2 := s.rules.MatchDetail(
						r.Method, rawPath, r.URL.RawQuery, string(bodyBytes),
						r.Header.Get("User-Agent"), includeBlock,
						s.vhostProfiles.categoriesSupprimablesPour(r.Host),
					)
					if h2 {
						cat, sev, mode, motif, hit = c2, s2, m2, mo2, true
					} else {
						hit = false
					}
				}
				// #4019 : un vhost qui déclare héberger un CMS (cms_vhosts) n'est
				// jamais sanctionné pour les chemins par défaut de CE CMS. Même
				// garde anti-contrebande que la Phase G : on ré-évalue sans la
				// catégorie, une autre règle touchée est traitée normalement.
				//
				// Sur un vhost sans ce CMS, une règle plus précise (filtre IA
				// d'une CVE, catégorie bloquante) qui touche aussi la requête
				// l'emporte : sa trace nomme la vulnérabilité visée. Une
				// catégorie detect ne l'emporte jamais (la sonde resterait
				// impunie).
				for exclues := map[string]bool(nil); hit; {
					cms := s.rules.SondeCMS(cat)
					if cms == "" {
						break
					}
					if !s.vhostProfiles.hebergeCMS(r.Host, cms) {
						c2, s2, m2, mo2, h2 := s.rules.MatchDetail(
							r.Method, rawPath, r.URL.RawQuery, string(bodyBytes),
							r.Header.Get("User-Agent"), includeBlock, s.rules.CategoriesSondeCMS(),
						)
						if h2 && m2 != modeDetect && !s.vhostProfiles.doitSupprimer(r.Host, rawPath, c2) {
							cat, sev, mode, motif = c2, s2, m2, mo2
						}
						break
					}
					if exclues == nil {
						exclues = make(map[string]bool, 2)
					}
					exclues[cat] = true
					cat, sev, mode, motif, hit = s.rules.MatchDetail(
						r.Method, rawPath, r.URL.RawQuery, string(bodyBytes),
						r.Header.Get("User-Agent"), includeBlock, exclues,
					)
					if hit && s.vhostProfiles.doitSupprimer(r.Host, rawPath, cat) {
						hit = false // chemin légitime du service de ce vhost (Phase G)
					}
				}
				// #4020 : motif de la bibliothèque. Jamais sur un vhost qui
				// héberge la techno visée (ré-évaluation sans cette catégorie,
				// comme la garde anti-contrebande ci-dessus) ; sinon la touche
				// est étiquetée bib:<famille>:<techno> dans le journal.
				libelle := cat
				if hit {
					cat, sev, mode, motif, libelle, hit = s.filtrerBibliotheque(r, rawPath, string(bodyBytes),
						includeBlock, cat, sev, mode, motif)
				}
				if hit && mode == modeDetect {
					// Observe only: log it, let it through. A detect category
					// must be as harmless as enabled:false, minus the log line
					// — so NO ban, NO nft decision, NO
					// ban-counter increment.
					if s.threatLog != nil {
						s.threatLog.Record(ThreatRecord{
							ClientIP: ip,
							Host:     r.Host,
							Method:   r.Method,
							Path:     rawPath,
							Category: libelle,
							Severity: sev,
							RuleID:   motif,
							Action:   "detect",
							UA:       r.Header.Get("User-Agent"),
							Tool:     étiquetteOutil(r.Header.Get("User-Agent"), rawPath),
							JA4:      s.lireJA4(r),
						})
					}
					hit = false // fall through to the normal proxy path
				}
				if hit && mode == modeEscalate {
					// Observe first, ban a persistent scanner. Uses a SEPARATE
					// counter (escalateBan) so probes for absent products never
					// mix with the block-mode ban signal. Self-contained: it does
					// NOT fall through to the block path below, which would double
					// count into s.ban.
					seuilCat, dureeCat := s.rules.ParamsBan(cat)
					compteur := s.escalateBan
					if compteur != nil && seuilCat > 0 {
						compteur = s.compteurEscalate(cat, seuilCat)
					}
					// #4019 : sonde d'un CMS absent de ce vhost. Journal et ban
					// sous « cms_sonde:<cms> », durée graduée comme un leurre
					// (24 h, puis 7 j à la récidive dans les 30 jours).
					etiquette, action := libelle, "banned" // #4020 : bib:<famille>:<techno>
					cms := s.rules.SondeCMS(cat)
					if cms != "" {
						etiquette = prefixeSondeCMS + cms
					}
					if compteur == nil {
						// No counter → observe like detect, never ban.
						s.logEscalate(r, ip, rawPath, etiquette, sev, motif, "detect")
						hit = false
					} else if count, banned := compteur.Record(ip, time.Now().Unix()); banned {
						// Threshold crossed: ban for real, exactly as the block
						// path's ban branch does — but gated on escalateBan.
						if cms != "" {
							action = s.actionBan(ip) // « epargne » : plage protégée, robot vérifié (#4008)
							dureeCat = dureeLeurre(s.recidivesSondeCMS(ip))
						}
						cat = etiquette
						s.logEscalate(r, ip, rawPath, cat, sev, motif, action)
						// Mirror the block path's journald line so an operator
						// tailing `journalctl -u secubox-waf-ng` for THREAT sees
						// escalate bans too — otherwise a banned scanner is
						// visible in the dashboard JSON but silent in the logs.
						log.Printf("sbxwaf: THREAT [%s] %s (escalate %d): %s", sev, ip, count, cat)
						s.appliquerBan(ip, cat, sev, dureeCat)
						writeBan(w)
						return
					} else {
						// Still observing: log and let it through.
						s.logEscalate(r, ip, rawPath, etiquette, sev, motif, "detect")
						hit = false
					}
				}
				if hit {
					// Task 3.2 — graduated WARNING/BAN response.
					//
					// When ban is wired (always in production), record the hit and
					// return a graduated response:
					//   count < threshold → WARNING (403, warning page)
					//   count >= threshold → BAN    (403, ban page)
					//
					// When ban is nil (legacy / no ban tracking), fall back to a
					// plain 403 so tests that don't inject ban still pass.
					if s.ban == nil {
						http.Error(w, "403 Forbidden: WAF blocked this request", http.StatusForbidden)
						return
					}

					count, banned := s.ban.Record(ip, time.Now().Unix())
					action := "warning"
					if banned {
						action = s.actionBan(ip)
					}

					// Log threat (best-effort: nil threatLog is a no-op).
					if s.threatLog != nil {
						s.threatLog.Record(ThreatRecord{
							ClientIP: ip,
							Host:     r.Host,
							Method:   r.Method,
							Path:     rawPath,
							Category: libelle,
							Severity: sev,
							// C'EST LE CHEMIN DE BLOCAGE, et c'est celui qui compte le
							// plus (#1313) : une requete BLOQUEE sans sa regle est une
							// decision qu'on ne peut pas expliquer — exactement ce que
							// le dossier ANSSI exige en §6.
							RuleID: motif,
							Action: action,
							UA:     r.Header.Get("User-Agent"),
							Tool:   étiquetteOutil(r.Header.Get("User-Agent"), rawPath),
							JA4:    s.lireJA4(r),
						})
					}

					log.Printf("sbxwaf: THREAT [%s] %s (%d/%d): %s",
						sev, ip, count, 3, cat)

					if banned {
						// Ban natif nft (appliquerBan → nftBan). LA SANCTION
						// EST APPLIQUÉE ICI, avant toute considération de
						// présentation — le leurre ne l'allège en rien.
						s.appliquerBan(ip, cat, sev, 0)
					}
					// #1290 — CE QUE L'ATTAQUANT VOIT, PAS CE QU'IL OBTIENT.
					// Sur un chemin-appât, la page de blocage est remplacée par
					// un leurre : elle annonçait « SecuBox / WAF / sbxwaf » à
					// chaque scanner, ce qui est l'information la plus utile de
					// sa reconnaissance et fait changer de comportement les
					// outils soignés. La requête reste bloquée — elle n'atteint
					// pas le backend — et tout ce qui précède (comptage,
					// verdict, ban, journal) a déjà eu lieu.
					if !s.leurre.SertAuLieuDeBloquer(w, r) {
						if banned {
							writeBan(w)
						} else {
							writeWarning(w, cat)
						}
					}
					return
				}
			}
		}

		// #896 Task 15 — bracket this request in the per-vhost signal emitter.
		// Placed here, AFTER the entire WAF-inspection block above (all its
		// escalate-ban/warning/ban early `return`s at lines ~502-545 have
		// already happened by this point) and after the earlier on-demand/
		// waker + 421 checks — so reaching this line means the request is
		// getting a REAL response for this vhost: either a media-cache hit
		// just below (genuine content served to the client — counts as
		// activity) or a proxied backend response (media-cache-miss path or
		// the plain path further down). A WAF 403/warning/ban, a graduated
		// or escalate ban, or the waker/421 branch never reaches this line,
		// so scanner/bot traffic that trips a block-mode rule can no longer
		// refresh last_request_ts and defeat auto-sleep on a public vhost
		// (the bug this placement fixes — see TestVhostSignalsExcludedForWAFBlock).
		// Gated to on-demand vhosts: those are the only ones the sleeper ever
		// acts on. A single placement here (rather than one at each of the
		// two proxy.ServeHTTP call sites, plus the cache-hit return) covers
		// all three: `defer` fires whichever exit path the function takes
		// from here on, so one Begin always pairs with exactly one End.
		// #4021 : défi de calcul des chemins coûteux déclarés, APRÈS les règles (aspirateur_ua inchangé), avant toute réponse réelle.
		if s.defiCalcul.Intercepte(w, r, host) {
			return
		}
		if s.vhostSignals != nil && s.onDemand != nil && s.onDemand.Contains(host) {
			s.vhostSignals.Begin(host)
			defer s.vhostSignals.End(host)
		}

		// #3919 : réponse faite à un candidat du détecteur de rotation, suivie jusqu'à sa fin. Rien pour toutes les autres requêtes.
		suivie := s.rotation.Suivre(candidat)
		if suivie != nil {
			defer s.rotation.Liberer()
			suivie.ResponseWriter = w
			w = suivie
			r = r.WithContext(context.WithValue(r.Context(), cleRotationReponse{}, suivie))
		}

		// Task 6.1 — media cache hit: serve from disk, bypass upstream.
		// Only for GET requests; cache is nil-safe.
		//
		// Cache key is composed from vhost + path+query so that two different
		// vhosts serving the same asset path (/logo.png) get distinct keys and
		// never cross-contaminate each other's cached content (vhost isolation;
		// mirrors Python media_cache.py r.pretty_url which includes the host).
		if s.mediaCache != nil && r.Method == http.MethodGet {
			vhostCacheURL := "https://" + r.Host + r.URL.RequestURI()
			// REVALIDER AVANT DE SERVIR (#1031).
			//
			// `Get` ne sait que verifier une expiration. Un fichier remplace sur
			// disque restait donc masque jusqu'a la fin de son TTL — constate sur
			// anibal-amiot.fr, ou un `app.js` mis a jour par `git pull` etait
			// servi dans sa version d'avant, sur les six domaines a la fois. Une
			// synchronisation aux cinq minutes ne sert a rien si le cache repond
			// l'ancienne version pendant l'heure qui suit.
			//
			// LE COUT EST UN ALLER-RETOUR VERS UN NGINX LOCAL — quelques centaines
			// d'octets pour un 304. Ce que le cache evite reste l'essentiel : le
			// transfert et l'inspection des gros medias.
			//
			// SANS VALIDATEUR, ON S'EN REMET AU TTL — faute de mieux, pas par
			// confiance. Un amont qui ne pose ni ETag ni Last-Modified ne permet
			// aucune question ; refuser alors tout cache le rendrait inutile
			// precisement pour les services qui n'en posent pas, c'est-a-dire
			// souvent ceux qui servent les gros medias que ce cache existe pour
			// eviter de retransferer. Le TTL borne alors la peremption, ce qui
			// est le compromis HTTP habituel.
			//
			// nginx, lui, pose les deux sur tout fichier statique : les sites
			// metablog — ceux qu'un `git pull` met a jour — sont donc revalides.
			if etag, lm := s.mediaCache.Validateurs(vhostCacheURL); etag != "" || lm != "" {
				if frais := amontInchange(ip, port, r, etag, lm); !frais {
					s.mediaCache.Invalide(vhostCacheURL)
				}
			}

			if cachedBody, cachedHdr, hit := s.mediaCache.Get(vhostCacheURL, r.Header.Get("Accept-Encoding")); hit {
				for k, vs := range cachedHdr {
					for _, v := range vs {
						w.Header().Set(k, v)
					}
				}
				w.Header().Set("X-SecuBox-Cache", "hit")
				// Conseiller de fraîcheur (#1092) : âge + TTL restant, pour voir en
				// test si l'on regarde du cache et depuis combien de temps.
				if age, ttl, ok := s.mediaCache.Freshness(vhostCacheURL); ok {
					w.Header().Set("X-SecuBox-Cache-Age", strconv.FormatInt(age, 10))
					w.Header().Set("X-SecuBox-Cache-TTL", strconv.FormatInt(ttl, 10))
				}
				w.Header().Set("X-SecuBox-WAF", "inspected")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(cachedBody)
				return
			}

			// Cache miss: wrap the proxy's ModifyResponse to capture and store the
			// response body after proxying. We need a wrapping proxy here so we can
			// intercept ModifyResponse without altering the cached proxy instance.
			//
			// Strategy: build a thin wrapper around the real proxy's transport that
			// buffers (up to maxObj bytes) and stores the response body.  We cannot
			// override proxy.ModifyResponse on a shared cached proxy safely, so
			// instead we use a ResponseWriter wrapper that tees the body to cache.
			//
			// Use a capturing ResponseWriter: let the upstream write normally to
			// the real ResponseWriter but simultaneously capture response headers +
			// body for MaybeStore.  The client always receives the full body —
			// we only buffer up to maxObj bytes for the cache and discard the rest
			// (the real body still flows through to the client).
			// Conseiller de fraîcheur (#1092) : une réponse cacheable non trouvée
			// en cache est un « miss » — l'annoncer explicitement plutôt que par
			// l'absence d'en-tête, pour lever le doute en test à l'aveugle.
			w.Header().Set("X-SecuBox-Cache", "miss")
			cw := &cachingResponseWriter{
				ResponseWriter: w,
				maxCapture:     s.mediaCache.maxObj,
			}

			// Wire a ModifyResponse on the fallback proxy path that we'll replace
			// if using a cached proxy. For the cached-proxy path, we instead use
			// a post-ServeHTTP hook via cw.
			//
			// Build an ad-hoc proxy that wraps the response via ModifyResponse.
			// We clone the existing proxy's behaviour but intercept ModifyResponse
			// to capture the body.  This avoids mutating the shared proxy instance.
			//
			// Simplest correct approach: let the real proxy handle the response
			// (including its own ModifyResponse for WAF headers), then store
			// whatever cw captured.
			relaye = true // #3257 : le corps part au backend (capture multipart)
			proxy.ServeHTTP(cw, r)
			s.rotationServie(suivie, candidat, r)

			// After proxying: if the response was cacheable and we captured enough
			// of the body, store it.  The full body was already written to the
			// client by the real proxy — we only stored a copy.
			// Synchronous: MaybeStore is fast (disk write) and must complete before
			// the next request can get a cache hit.
			sc := cw.statusCode
			if sc == 0 {
				sc = http.StatusOK // implicit 200 when WriteHeader was never called
			}
			if sc == http.StatusOK && cw.captured {
				s.mediaCache.MaybeStore(r, &http.Response{
					StatusCode: sc,
					Header:     cw.respHeader,
				}, cw.body, vhostCacheURL)
			}
			return
		}

		relaye = true // #3257 : le corps part au backend (capture multipart)
		proxy.ServeHTTP(w, r)
		s.rotationServie(suivie, candidat, r)
	})
}

// rotationServie dépose la page d'un candidat (#3919) pour analyse, si elle est partie en entier : le verdict s'ouvrira hors de la requête. Atteinte seulement au retour NORMAL du proxy : un client qui
// coupe ou un amont tronqué fait paniquer le proxy (ErrAbortHandler) ou annule le contexte.
func (s *Server) rotationServie(suivie *rotationReponse, candidat *rotCandidat, r *http.Request) {
	if suivie == nil || r.Context().Err() != nil {
		return
	}
	s.rotation.Analyser(suivie, candidat, time.Now())
}

// logEscalate writes one threat record for an escalate-mode hit. `action` is
// "detect" while observing and "banned" once the threshold is crossed.
// lireJA4 renvoie l'empreinte TLS JA4 déposée par HAProxy dans l'en-tête de
// confiance (#1070, phase E), ou "" si non configuré. On ne lit QUE l'en-tête
// nommé : HAProxy le réécrit à chaque requête, un client ne peut pas le forger.
func (s *Server) lireJA4(r *http.Request) string {
	if s.ja4Header == "" {
		return ""
	}
	return r.Header.Get(s.ja4Header)
}

// fenetreCorps est la fenêtre d'inspection du corps (--max-body-inspect), ou
// defaultMaxBodyInspect si elle n'est pas posée. La capture multipart (#3257)
// en prend le minimum avec 1 Mio (fenetreCapture).
func (s *Server) fenetreCorps() int64 {
	if s.maxBodyInspect > 0 {
		return s.maxBodyInspect
	}
	return defaultMaxBodyInspect
}

// appliquerBan sanctionne une IP via le drop nft natif (#1070, phase B). Le WAF
// bloque LUI-MÊME, sans relais externe (#1218) : un WAF qui ne sait pas bloquer
// sans un tiers n'est pas un WAF. Le drop est posé par sbxwaf dans sa propre
// chaîne nft (voir nftban.go), effectif de façon autonome.
//
// Si nftBan est nil, RIEN ne bloque : c'est journalisé au démarrage plutôt que
// laissé à deviner (voir main()).
//
// duree : durée de la catégorie (#3732) ; 0 = durée globale (-nft-ban-duration).
// actionBan rend l'action à journaliser pour un ban décidé : « banned », ou « epargne » quand la pose l'écartera (#4008).
func (s *Server) actionBan(ip string) string {
	if s.nftBan != nil && s.nftBan.Epargne(ip) != "" {
		return "epargne"
	}
	return "banned"
}

func (s *Server) appliquerBan(ip, cat, sev string, duree time.Duration) {
	if s.nftBan == nil {
		return
	}
	if duree > 0 {
		go s.nftBan.BanFor(ip, cat, sev, duree)
		return
	}
	go s.nftBan.Ban(ip, cat, sev)
}

// compteurEscalate rend le compteur escalate propre à une catégorie qui porte
// "ban_seuil" (#3732), créé à la demande. Un rechargement qui change le seuil
// remplace le compteur.
func (s *Server) compteurEscalate(cat string, seuil int) *Ban {
	s.escalateCatsMu.Lock()
	defer s.escalateCatsMu.Unlock()
	if b, ok := s.escalateCats[cat]; ok && b.threshold == seuil {
		return b
	}
	fenetre := s.escalateFenetre
	if fenetre <= 0 {
		fenetre = 24 * time.Hour
	}
	if s.escalateCats == nil {
		s.escalateCats = make(map[string]*Ban)
	}
	b := NewBan(fenetre, seuil)
	s.escalateCats[cat] = b
	return b
}

// recordHostAnomaly journalise et sanctionne un Host non routé (#1070, phase A).
// N'ÉCRIT PAS de réponse : l'appelant renvoie toujours 421 (ne rien divulguer).
//
// Classes FORTES (vide/IP/DGA) → ban premier coup (nft immédiat) :
// aucun usage légitime. Classe FAIBLE (unrouted) → compteur gradué, car un lien
// périmé légitime existe. Un client LAN est exempté de ban (mauvaise config, pas
// attaque) mais reste journalisé.
func (s *Server) recordHostAnomaly(r *http.Request, host string) {
	s.recordHostAnomalyAvecLeurre(r, host, "", "")
}

// recordHostAnomalyAvecLeurre journalise l'anomalie ET ce que le leurre a semé.
// Les deux vont ensemble : sans le semis, la marque retrouvée plus tard
// n'aurait aucun contexte — on saurait qu'elle est nôtre, pas d'où elle vient.
func (s *Server) recordHostAnomalyAvecLeurre(r *http.Request, host, leurre, filigrane string,
	rejouees ...[]string) {
	cls := classifyHost(host)
	ip := clientIP(r)
	// LE TRAFIC DE LA BOÎTE AVEC ELLE-MÊME N'EST PAS UNE ANOMALIE (#1859). Les
	// modules s'appellent en `Host: localhost` depuis 127.0.0.1 (hub/status,
	// /portal/…) : ~12 700 lignes par jour qui noyaient les vraies sondes. Il faut
	// les DEUX conditions — un client venu de l'extérieur qui annonce `localhost`
	// reste une anomalie, et reste journalisé.
	if traficInterne(host, ip) {
		return
	}
	lan := privateCIDR(ip)
	// NOTRE PROPRE DOMAINE N'EST JAMAIS UN SCANNER (#1266). Un hôte de première
	// partie non routé est un alias/lien qu'on n'a pas câblé (l'appli Nextcloud
	// iOS sur nextcloud.gk2.secubox.in), pas une attaque. Le bannir a coupé un
	// vrai utilisateur — et via le CGNAT mobile, son navigateur avec. On observe.
	firstParty := estPremierePartie(host, s.widgetHosts)

	action := "detect"
	switch {
	case lan:
		action = "detect" // LAN : on observe, on ne bannit pas
	case firstParty:
		action = "detect" // notre domaine : jamais de ban (config à câbler, pas une attaque)
	case cls.Strong:
		action = s.actionBan(ip) // vide/IP/DGA : ban dès le premier coup
	case leurre != "" && s.leurreBan:
		action = s.actionBan(ip) // le leurre n'est servi qu'à un extérieur sur un hôte non à nous : ban gradué (#2238)
	case s.ban != nil:
		if _, banned := s.ban.Record(ip, time.Now().Unix()); banned {
			action = s.actionBan(ip)
		} else {
			action = "warning"
		}
	}

	cat := "host_anomaly:" + cls.Name
	if s.threatLog != nil {
		traits := traitsComportementaux(r)
		// DÉDUCTION SANS CROIRE L'USER-AGENT. Si l'outil ne s'annonce pas, on
		// propose quand même une famille — tirée de la forme de la requête et
		// de ce que la sonde cherchait. Le résultat porte un « ? » : c'est une
		// déduction, pas un nom.
		outil := étiquetteOutil(r.Header.Get("User-Agent"), r.URL.Path)
		if outil == "" {
			outil = familleDeduite(traits, classeSonde(r.URL.Path))
		}
		s.threatLog.Record(ThreatRecord{
			ClientIP: ip, Host: r.Host, Method: r.Method, Path: r.URL.Path,
			Category: cat, Severity: cls.Sev, Action: action,
			UA:   r.Header.Get("User-Agent"),
			Tool: outil,
			JA4:  s.lireJA4(r),

			EmpreinteHTTP: signatureEnTetes(r),
			Traits:        traits,
			Leurre:        leurre,
			Filigrane:     filigrane,
			// Les marques vues dans l'URL/les en-têtes ET celles trouvées dans
			// un corps POST par le leurre : le rejeu passe par le second
			// chemin, et c'est justement celui qui compte.
			MarqueRevenue: fusionneMarques(s.marquesRevenues(r), rejouees...),
		})
	}
	if action == "banned" {
		log.Printf("sbxwaf: THREAT [%s] %s host-anomaly=%s host=%q", cls.Sev, ip, cls.Name, r.Host)
		if leurre != "" && s.leurreBan && !cls.Strong && s.nftBan != nil {
			plancher := time.Duration(0)
			if len(fusionneMarques(s.marquesRevenues(r), rejouees...)) > 0 {
				plancher = 24 * time.Hour // une marque rejouée prouve que la source a moissonné le leurre
			}
			s.banLeurre(ip, cls.Name, cls.Sev, plancher)
		} else {
			s.appliquerBan(ip, cat, cls.Sev, 0)
		}
	}
}

// `ruleID` PORTE LA REGLE QUI A DECIDE (#1313). Une escalade sans sa regle
// est aussi opaque qu'une detection sans la sienne : on sait qu'on a agi,
// pas sur quoi. C'est ce que le dossier ANSSI appelle l'explicabilite d'une
// decision de blocage.
func (s *Server) logEscalate(r *http.Request, ip, rawPath, cat, sev, ruleID, action string) {
	if s.threatLog == nil {
		return
	}
	s.threatLog.Record(ThreatRecord{
		ClientIP: ip,
		Host:     r.Host,
		Method:   r.Method,
		Path:     rawPath,
		Category: cat,
		Severity: sev,
		RuleID:   ruleID,
		Action:   action,
		UA:       r.Header.Get("User-Agent"),
		Tool:     étiquetteOutil(r.Header.Get("User-Agent"), rawPath),
		JA4:      s.lireJA4(r),
	})
}

// parseTrustedHosts parses a comma-separated list of hostnames into a set.
// Empty entries are silently skipped.
func parseTrustedHosts(csv string) map[string]struct{} {
	m := make(map[string]struct{})
	for _, h := range strings.Split(csv, ",") {
		h = strings.TrimSpace(h)
		if h != "" {
			m[strings.ToLower(h)] = struct{}{}
		}
	}
	return m
}

// hostDans dit si l'en-tete Host figure dans l'ensemble donne, avec ou sans
// port (#1027).
//
// FACTORISE A PARTIR D'isTrustedHost. Deux ensembles d'hotes lus par deux
// comparateurs differents finiraient par diverger sur la casse ou sur le port
// — et la divergence se verrait le jour ou l'un des deux laisserait passer ce
// que l'autre bloque.
func hostDans(ensemble map[string]struct{}, hostHeader string) bool {
	if len(ensemble) == 0 {
		return false
	}
	lh := strings.ToLower(strings.TrimSpace(hostHeader))
	if _, ok := ensemble[lh]; ok {
		return true
	}
	if bare, _, err := net.SplitHostPort(lh); err == nil {
		if _, ok := ensemble[bare]; ok {
			return true
		}
	}
	return false
}

// isSkipBodyHost dit si le CORPS des requetes de cet hote doit rester
// non inspecte. Chemin, requete et UA le restent pleinement. Voir
// skipBodyHosts pour le pourquoi.
func (s *Server) isSkipBodyHost(hostHeader string) bool {
	return hostDans(s.skipBodyHosts, hostHeader)
}

// isTrustedHost reports whether the given Host header value (with optional port)
// belongs to the trusted-host whitelist. Matches the Python check_request
// trusted-host skip (secubox_waf.py:761-763). Checked before WAF inspection so
// internal services (gitea, admin panel) are never WAF-inspected or banned.
func (s *Server) isTrustedHost(hostHeader string) bool {
	if len(s.trustedHosts) == 0 {
		return false
	}
	lh := strings.ToLower(strings.TrimSpace(hostHeader))
	if _, ok := s.trustedHosts[lh]; ok {
		return true
	}
	// Also check bare hostname (without port) in case hostHeader includes a port.
	bare, _, err := net.SplitHostPort(lh)
	if err == nil {
		if _, ok := s.trustedHosts[bare]; ok {
			return true
		}
	}
	return false
}

// splitHostPort splits "host:port" into its components, parsing port as int.
// Exported to package scope so tests can call it directly.
func splitHostPort(addr string) (host string, port int, err error) {
	h, ps, e := net.SplitHostPort(addr)
	if e != nil {
		return "", 0, e
	}
	p, e := strconv.Atoi(ps)
	if e != nil {
		return "", 0, fmt.Errorf("invalid port %q: %w", ps, e)
	}
	return h, p, nil
}

func cheminsCatalogues(liste string) (out []string) {
	for _, c := range strings.Split(liste, ",") {
		if c = strings.TrimSpace(c); c != "" {
			out = append(out, c)
		}
	}
	return
}

func main() {
	listen := flag.String("listen", ":8080", "address to listen on (e.g. :8080 or 0.0.0.0:8080)")
	caCert := flag.String("ca-cert", "", "path to CA certificate PEM file (required for TLS forging)")
	caKey := flag.String("ca-key", "", "path to CA private key PEM file (or combined cert+key bundle)")
	routesFile := flag.String("routes", "", "path to haproxy-routes.json (hot-reloaded on mtime change)")
	rules := flag.String("rules", "", "path to rules file (loaded by Task 2.1)")
	// #896: SecuBox scale-to-zero — vhosts in this set that have no live route
	// (the sleeper stopped them) are proxied to the waker splash instead of 421.
	hotesLocauxFichier := flag.String("hotes-locaux", "/etc/secubox/waf/hotes-locaux.json",
		"#4781 : JSON array of vhosts reserved to private/mesh clients (hot-reloaded); missing file = none")
	onDemandVhosts := flag.String("on-demand-vhosts", "",
		"path to on-demand-vhosts.json (JSON array of vhosts; hot-reloaded); empty disables the waker branch")
	// #896 Task 15: per-vhost last-request/active-conns signal the
	// profiles-side sleeper (api/sleeper.py) reads to decide idleness.
	// Only ever populated for on-demand vhosts (see handler()); empty disables.
	vhostSignalsFile := flag.String("vhost-signals", "/var/cache/secubox/waf/vhost-signals.json",
		"path for the per-vhost last-request/active-conns JSON snapshot (scale-to-zero signal source); empty disables")
	upstreamTimeout := flag.Duration("upstream-timeout", 10*time.Second, "per-request upstream timeout")
	honeypot := flag.Bool("honeypot", false,
		"servir des réponses plausibles et inertes aux hôtes NON ROUTÉS pour "+
			"observer la suite des sondes (#1290). Apprentissage seul : aucun "+
			"ban, aucun blocage. Défaut INACTIF — on n'arme pas un piège en silence.")
	honeypotSecret := flag.String("honeypot-secret", "/etc/secubox/secrets/filigrane",
		"secret local du filigrane. Absent → le leurre sert des contenus SANS "+
			"marque plutôt que des marques invérifiables.")
	gardeIsoles := flag.String("garde-isoles", defaultGardeIsoles,
		"Liste JSON des adresses isolées par secubox-garde (#3800) ; vide = désactivé")
	decorsChemin := flag.String("decors", "/etc/secubox/waf/decors.json", "décors par nom d'hôte servis aux adresses détournées par le geste leurre (#4096) ; absent = théâtre seul")
	leurresIPChemin := flag.String("leurres-ip", defaultLeurresIP,
		"Liste JSON des adresses redirigées vers le théâtre par le geste leurre (#3723, root seul) ; vide = désactivé")
	hostAnomaly := flag.Bool("host-anomaly", true,
		"traiter un Host non routé (vide/IP/DGA/inconnu) comme signal scanner "+
			"— journaliser + bannir au lieu d'un 421 muet (#1070)")
	actorSocket := flag.String("actor-socket", "/run/secubox/actord.sock",
		"socket d'ingestion sbx-actord — émission Actor Intelligence fire-and-forget (\"\" = désactivé)")
	geoipPath := flag.String("geoip-country", "/usr/share/GeoIP/GeoLite2-Country.mmdb",
		"base MaxMind du pays source, lue LOCALEMENT (\"\" = désactivée). Le pays "+
			"alimente la carte du renseignement et la moitié de la définition d'une "+
			"campagne (plusieurs IP OU plusieurs pays)")
	geoipASN := flag.String("geoip-asn", "/var/lib/GeoIP/GeoLite2-ASN.mmdb",
		"base MaxMind des ASN, lue LOCALEMENT (\"\" = désactivée) : réseau de l'adresse source sur chaque alerte (#3919)")
	reseauxClasses := flag.String("reseaux-classes",
		"/usr/share/secubox/waf/reseaux-classes.toml,/etc/secubox/waf/reseaux-classes.toml",
		"catalogues de classes de réseaux, séparés par des virgules ; le dernier gagne ASN par ASN (#3919)")
	publicsDossiers := flag.String("publics-dossiers", "/etc/secubox/waf/publics,/usr/share/secubox/waf/publics",
		"dossiers des fichiers publics par défaut (robots.txt, humans.txt, security.txt.modele), le premier qui a le fichier gagne ; \"\" = désactivé (#4157)")
	publicsConfig := flag.String("publics-config", "/etc/secubox/waf/publics.toml",
		"réglages des fichiers publics (IA, moteurs, contact, langues, humains, exceptions par vhost), relus à chaud ; sans contact, security.txt n'est pas servi (#4157, #4159)")
	threatLog := flag.String("threat-log", "/var/log/secubox/waf/waf-threats.log",
		"path for append-only WAF threat log (NDJSON, one record per hit)")
	// Ban nft natif (#1070 phase B) — WAF autonome.
	nftBanEnabled := flag.Bool("nft-ban", false,
		"ban natif nft (#1070) : le WAF pose ses propres drops "+
			"dans inet <table> waf_ban{,6}, persistants et à retrait différé (nécessite CAP_NET_ADMIN)")
	nftPath := flag.String("nft-path", "nft", "chemin de l'exécutable nft")
	nftTable := flag.String("nft-table", "secubox", "table nft inet pour les sets de ban")
	banStore := flag.String("ban-store", "/var/lib/secubox/waf/bans.jsonl",
		"journal JSONL des bans nft (persistance + audit ; rechargé au démarrage)")
	// #3816 : compactage du journal (fenêtre, archives mensuelles gzip, purge). Fenêtre ramenée à 30 j au moins.
	banStoreFenetre := flag.Duration("ban-store-fenetre", 31*24*time.Hour,
		"lignes de bans.jsonl gardées telles quelles (30 j au moins : récidive leurre/campagne, plafond de chaîne, vue /enforcement) ; "+
			"au-delà, seuls les bans actifs et leur chaîne restent, le reste part en archive mensuelle gzip")
	banStoreArchives := flag.Int("ban-store-archives", 6, "archives mensuelles bans-AAAAMM.jsonl.gz gardées (mois)")
	banStoreCompactage := flag.Duration("ban-store-compactage", time.Hour, "intervalle de compactage de bans.jsonl (0 : au démarrage seulement)")
	banStoreSeuil := flag.Int64("ban-store-seuil", 256*1024, "octets archivables en dessous desquels bans.jsonl n'est pas réécrit")
	nftBanDuration := flag.Duration("nft-ban-duration", 4*time.Hour, "durée d'un ban nft")
	nftEtat := flag.String("nft-etat", "/var/cache/secubox/waf/nft-etat.json",
		"état du blocage nft (actif, réparations, dernier échec), réécrit à chaque veille — lu par le tableau de bord (#1693)")
	// #1070 phase D — mode hors-ligne : corréler le journal de menaces en
	// campagnes (attaquants au même workflow) et sortir la synthèse JSON.
	correlate := flag.String("correlate", "",
		"corréler waf-threats.log en campagnes et afficher la synthèse JSON, puis quitter")
	ja4Header := flag.String("ja4-header", "",
		"en-tête de confiance portant l'empreinte TLS JA4 injectée par HAProxy "+
			"(ex. X-Sbx-JA4) — clé de corrélation anti-spoof (#1070) ; vide = désactivé")
	// #1080 phase G — règles adaptatives par vhost : profils de service déclaratifs
	// qui suppriment une empreinte de reconnaissance légitime À L'INTÉRIEUR du
	// service (clone git chez gitea, /.well-known/ chez nextcloud…).
	vhostProfiles := flag.String("vhost-profiles", "",
		"fichier JSON déclaratif des profils de service par vhost (#1080) : supprime "+
			"une signature de reconnaissance légitime dans le service d'un vhost ; vide = désactivé")
	// Task 5.1: RGPD Set-Cookie ledger.
	cookieAuditLog := flag.String("cookie-audit-log", DefaultCookieAuditLog,
		"path for RGPD cookie audit JSONL ledger (one record per Set-Cookie); empty disables")
	// Task 6.1: response media cache.
	mediaCacheDir := flag.String("media-cache-dir", "/var/cache/secubox/waf/media",
		"directory for the response media cache (16 MiB/obj, 2 GiB total); empty disables")
	// #747: non-attacker visit statistics — aggregate legit traffic (client type,
	// OS, vhost, status, top IPs) flushed to a JSON snapshot the WAF API geo-maps.
	visitsStats := flag.String("visits-stats", "/var/log/secubox/waf/visits-stats.json",
		"path for the non-attacker visit-stats JSON snapshot (client type/OS/vhost/geo); empty disables")
	// #4529 : journal d'accès des amonts directs (vhosts DMZ hors nginx), lu par secubox-metrics.
	accesDirectLog := flag.String("direct-access-log", "/var/log/secubox/waf/direct-access.log",
		"journal d'accès (format secubox-hosts.log) des requêtes relayées vers un amont qui n'est pas le nginx local ; vide = coupé")
	accesDirectNginx := flag.String("direct-access-nginx-ports", "80,9080",
		"ports du nginx local (sur une adresse de bouclage) : ces amonts ne sont pas journalisés, nginx le fait déjà")
	// #747: WAF-injected SecuBox health banner on FIRST-PARTY sites (HTML only).
	widgetHosts := flag.String("widget-hosts", "gk2.secubox.in,secubox.in,gk2.net,cybermind.fr",
		"comma-separated first-party host suffixes: bandeau santé + EXEMPTION de ban "+
			"host-anomaly (notre propre domaine n'est jamais un scanner, #1266); empty disables")
	widgetExclude := flag.String("widget-exclude", "",
		"applications tierces dont on n'injecte pas le HTML (elles restent inspectees)")
	bannerOrigin := flag.String("health-banner-origin", "https://admin.gk2.secubox.in",
		"absolute Hub origin the injected health banner loads its asset + metrics APIs from (CDN-injected); empty disables")
	// Body inspection cap: only the first N bytes of the request body are scanned.
	// Payloads beyond this offset are NOT inspected (documented parity gap vs Python full-body scan).
	// Raise for stricter coverage; truncation events are always audit-logged regardless of this cap.
	maxBodyInspectFlag := flag.Int64("max-body-inspect", defaultMaxBodyInspect,
		"max bytes of request body to inspect for WAF rules (default 1 MiB); truncation is audit-logged")
	// Trusted-host skip: WAF inspection is bypassed for these hostnames (comma-separated).
	// Mirrors Python check_request whitelist (secubox_waf.py:761-763).
	// Default list matches the Python source: git.gk2.secubox.in, git.secubox.in,
	// admin.gk2.secubox.in, 10.100.0.1:9080.
	wafSkipHosts := flag.String("waf-skip-hosts",
		"git.gk2.secubox.in,git.secubox.in,admin.gk2.secubox.in,10.100.0.1:9080",
		"comma-separated hostnames to bypass WAF inspection entirely (mirrors Python trusted-host list)")
	// Corps non inspecte pour ces hotes (#1027) : voir skipBodyHosts.
	// VIDE PAR DEFAUT. Sauter le corps est une renonciation, meme etroite :
	// elle doit etre demandee hote par hote, jamais heritee.
	wafSkipBodyHosts := flag.String("waf-skip-body-hosts", "",
		"hotes (separes par des virgules) dont le corps de requete n'est pas inspecte ; chemin, requete et UA le restent")
	// escalate mode: separate long-window counter (a slow scanner probing over
	// hours/days must still trip a ban even though each individual probe is
	// only observed, not blocked).
	escalateWindow := flag.Duration("escalate-window", 24*time.Hour,
		"sliding window for escalate-mode categories (a slow scanner needs a long window)")
	escalateThreshold := flag.Int("escalate-threshold", 3,
		"probes within the escalate window before an IP is banned")
	scanSensor := flag.Bool("scan-sensor", false, "capteur pare-feu : relit l'ensemble nft des paquets rejetés (nftables.d/zz-secubox-scan-tap.nft) et émet les balayages de ports vers actord (#2240)")
	scanSeuil := flag.Int("scan-seuil", 8, "ports DISTINCTS frappés par une même adresse (10 min) pour parler de balayage vertical")
	leurreBan := flag.Bool("leurre-ban", false, "ban dès le premier hit sur le leurre (hôte non routé, hors LAN et première partie), durée graduée 24 h / 7 j à la récidive (#2238, #3988)")
	campagneBanMode := flag.String("campagne-ban", "off", "ban des campagnes (même workflow de sondes, haute valeur) : off | propose | auto (#2238)")
	campagneBanEtat := flag.String("campagne-ban-etat", "/var/lib/secubox/waf/campagne-ban-etat.json", "état du ban des campagnes pour le panneau")
	mesuresMode := flag.String("mesures", "off", "échelle de réponse d'actord appliquée : délai, défi (preuve de travail), tarpit, ban : off | propose | auto (#2274)")
	mesuresFichier := flag.String("mesures-fichier", "/run/secubox/actord-mesures.json", "mesures publiées par actord")
	defiCalculFichier := flag.String("defi-calcul", "", "défi de calcul par vhost et par chemin (#4021) : fichier JSON (/etc/secubox/waf/defi-calcul.json) ; vide = désactivé")
	defiCalculCle := flag.String("defi-calcul-cle", "/etc/secubox/secrets/waf-defi-calcul.key", "clé HMAC des jetons et laissez-passer du défi de calcul")
	mesuresMaxBans := flag.Int("mesures-max-bans-heure", 20, "coupe-circuit : bans de l'échelle de réponse par heure glissante")
	reevaluation := flag.String("reevaluation", "off", "kill switch logique : réévalue chaque ban à l'échéance, RELEASE ou EXTEND gradué (jamais permanent, plafond 30 j) : off | propose | auto (#2240 phase 4)")
	reevalPreuves := flag.String("reevaluation-preuves", "/var/lib/secubox/waf/reevaluations.jsonl", "journal des réévaluations (une ligne par transition, append-only)")
	mesuresPreuves := flag.String("mesures-preuves", "/var/lib/secubox/waf/mesures.jsonl", "journal des mesures appliquées ou écartées (une ligne par première décision, append-only)")
	// #3820 : compactage des journaux de preuves (mesures, réévaluations) : suffixe récent gardé, le reste en archives mensuelles gzip.
	preuvesFenetre := flag.Duration("preuves-fenetre", 8*24*time.Hour,
		"lignes de mesures.jsonl et reevaluations.jsonl gardées telles quelles (24 h au moins ; toujours plus des 8 Mio de fin "+
			"relus par /mesures et des 5 000 dernières lignes relues par /reevaluations) ; le reste part en archive mensuelle gzip")
	preuvesArchives := flag.Int("preuves-archives", 6, "archives mensuelles mesures-AAAAMM.jsonl.gz et reevaluations-AAAAMM.jsonl.gz gardées (mois)")
	preuvesSeuil := flag.Int64("preuves-seuil", 1024*1024, "octets archivables en dessous desquels un journal de preuves n'est pas réécrit")
	reevalSeuil := flag.Uint64("reeval-seuil", seuilReevalDefaut, "paquets reçus pendant le ban à partir desquels l'adresse est jugée insistante")
	campagneBanMaxHeure := flag.Int("campagne-ban-max-heure", 30, "coupe-circuit : bans de campagne maximum par heure glissante")
	actorBanMode := flag.String("actor-ban", "off", "ban automatique piloté par Actor Intelligence : off | propose (n'applique rien, écrit les candidats) | auto")
	actorProps := flag.String("actor-propositions", "/run/secubox/actord-propositions.json", "fichier de propositions publié par sbx-actord")
	actorBanEtat := flag.String("actor-ban-etat", "/var/lib/secubox/waf/actor-ban-etat.json", "état du ban automatique (candidats, décisions, plafond) pour le panneau")
	actorBanMin := flag.Int("actor-ban-min", 2, "sanctions LOCALES de ce WAF (hors bans automatiques) requises dans la fenêtre avant un ban automatique")
	actorBanMaxHeure := flag.Int("actor-ban-max-heure", 20, "coupe-circuit : bans automatiques maximum par heure glissante")
	actorBanProtegees := flag.String("actor-ban-protegees", "", "adresses/plages (CIDR, virgules) jamais bannies automatiquement, en plus du privé/local (box, Freebox, mesh)")
	volumeMode := flag.String("volume", "off", "compteurs de volume HTTP à fenêtres glissantes 1/10/60 s : off | propose (journal seulement) | auto (#4084 : DELAY puis CHALLENGE des sources, signal actord ; exige --mesures auto)")
	volumeProfil := flag.String("volume-profil", "pro", "préréglage des seuils de volume : maison | pro | fai")
	volumeJournal := flag.String("volume-journal", "/var/log/secubox/waf/volume.jsonl", "dépassements de volume (une ligne par clé et par fenêtre, aucune adresse en clair)")
	volumeConfig := flag.String("volume-config", "/etc/secubox/waf/volume.toml", "profil et seuils de volume, relus à chaud ; refusé en entier si invalide (#4086)")
	volumeEtat := flag.String("volume-etat", "/var/lib/secubox/waf/volume-etat.json", "état agrégé des compteurs de volume (panneau)")
	rotationMode := flag.String("rotation", "off", "détecteur de campagnes à rotation web (même signature, adresses louées) : off | propose | auto (#3919)")
	rotationVerdict := flag.String("rotation-verdict", "differe", "verdict d'une adresse portant la signature d'une campagne établie : differe (bannie seulement si aucune preuve de navigateur — ressource, cookie, référent… — n'est venue d'elle 10 s après sa page ni dans les 7 jours) | immediat")
	rotationEtat := flag.String("rotation-etat", "/var/lib/secubox/waf/rotation-etat.json", "état des campagnes à rotation (panneau, relevé populations)")
	rotationMaxHeure := flag.Int("rotation-max-heure", 1500, "coupe-circuit : bans de rotation maximum par heure glissante")
	rotationSortiesTor := flag.String("rotation-sorties-tor", "/var/lib/secubox/ipblock/lists/TOR Exit Nodes.txt", "liste locale des sorties Tor (secubox-ipblock), jamais bannies ; absente = garde inactive, signalée dans l'état")
	rotationRejeu := flag.Bool("rotation-rejeu", false, "rejeu HORS LIGNE du détecteur de rotation sur les journaux d'accès nginx donnés en arguments (.gz admis) : rapport JSON sur la sortie standard, puis fin. Rien n'est banni ni écrit (#3919)")
	rotationRejeuSansGrace := flag.Bool("rotation-rejeu-sans-grace", true, "rejeu : juger dès la première ligne ; false : comme en auto avec une mémoire vide, rien n'est jugé les 24 premières heures")
	rotationRejeuAdresses := flag.Bool("rotation-rejeu-adresses", false, "rejeu : donner au plus 20 adresses en exemple par campagne (défaut : des comptes seulement)")
	verifier := flag.Bool("verifier", false, "vérifie les drapeaux, les règles, les routes, les profils, les plages protégées et les journaux à ouvrir, puis quitte (0 : le WAF peut démarrer) ; n'écoute pas, n'écrit rien, ne touche pas à nft (#3932)")
	flag.Parse()

	if *verifier {
		log.SetOutput(io.Discard) // le bilan tient en une ligne
		bilan, err := VerifierConfiguration(ConfigVerifiee{Regles: *rules, Routes: *routesFile, Profils: *vhostProfiles,
			Cookies: *cookieAuditLog, Menaces: *threatLog, Protegees: *actorBanProtegees, Restants: flag.Args()})
		if err != nil {
			fmt.Fprintf(os.Stderr, "sbxwaf: vérification : %v\n", err)
			os.Exit(1)
		}
		fmt.Println("sbxwaf: vérification : " + bilan)
		return
	}

	protegees := parseCIDRs(*actorBanProtegees) // une fois : ce qui est écarté n'est dit qu'une fois

	// #3919 — rejeu hors ligne du détecteur de rotation : ni écoute, ni proxy, ni nft, ni écriture.
	if *rotationRejeu {
		var cl classeur
		if *geoipASN != "" {
			cl = reseau.Ouvrir(*geoipASN, cheminsCatalogues(*reseauxClasses)...)
		}
		log.SetOutput(io.Discard) // les messages du détecteur (dates réelles) n'ont pas de sens ici : tout est dans le rapport
		grace := rotationGraceVide
		if *rotationRejeuSansGrace {
			grace = -1
		}
		err := Rejouer(flag.Args(), RotationConfig{Verdict: *rotationVerdict, MaxParHeure: *rotationMaxHeure, Grace: grace,
			Protegees: protegees, SortiesTor: *rotationSortiesTor}, cl, *rotationRejeuAdresses, os.Stdout)
		if err != nil {
			fmt.Fprintf(os.Stderr, "sbxwaf: rejeu : %v\n", err)
			os.Exit(1)
		}
		return
	}

	// #1070 phase D — mode corrélation hors-ligne : on lit le journal, on affiche
	// les campagnes en JSON et on quitte (ni écoute, ni proxy).
	if *correlate != "" {
		sum, err := CorrélerMenaces(*correlate)
		if err != nil {
			// UN JOURNAL ABSENT N'EST PAS UNE ERREUR (#1362). Après un
			// redémarrage, `waf-threats.log` n'existe pas tant qu'aucune menace
			// n'a été écrite — et le service de synthèse, lancé au démarrage,
			// échouait alors en dur : `secubox-waf-campaigns` en échec sur une
			// box parfaitement saine, et un état systemd « degraded » qui ne
			// voulait rien dire.
			//
			// « Rien à corréler » et « je n'arrive pas à corréler » sont deux
			// choses différentes. On rend une synthèse VIDE, en le disant sur
			// stderr, et on sort proprement. Toute autre erreur reste fatale.
			if errors.Is(err, os.ErrNotExist) {
				fmt.Fprintf(os.Stderr, "sbxwaf: %s absent — aucune menace à corréler\n", *correlate)
				os.Stdout.Write([]byte("{\"campagnes\":[],\"attaquants\":0}\n"))
				return
			}
			log.Fatalf("sbxwaf: corrélation %q: %v", *correlate, err)
		}
		b, _ := json.MarshalIndent(sum, "", "  ")
		os.Stdout.Write(append(b, '\n'))
		return
	}

	// L'ÉCOUTE D'ABORD (#3932). Le port fermé, HAProxy rend 503 ; ouvert, une connexion attend dans la file du noyau que tout
	// ce qui suit soit chargé, règles et chaîne de bans comprises : RIEN n'est servi avant httpSrv.Serve, tout en bas.
	ecoute, err := net.Listen("tcp", *listen)
	if err != nil {
		log.Fatalf("sbxwaf: écoute %s : %v", *listen, err)
	}

	// rules is consumed below when --rules is provided.

	// Build the shared transport FIRST so it can be passed to LoadRoutes.
	// Every proxy — startup-built and reload-built — will share this pool and
	// dial timeout.  The same pointer is stored in srv.transport for the
	// handler's fallback path.
	sharedTransport := &http.Transport{
		DialContext: (&net.Dialer{
			Timeout: *upstreamTimeout,
		}).DialContext,
		ResponseHeaderTimeout: *upstreamTimeout,
		MaxIdleConns:          256,
		MaxIdleConnsPerHost:   32,
		IdleConnTimeout:       90 * time.Second,
	}

	// Task 5.1: RGPD cookie-audit ledger. Disabled when --cookie-audit-log is empty.
	var cookieAudit *CookieAudit
	if *cookieAuditLog != "" {
		cookieAudit = NewCookieAudit(*cookieAuditLog)
		log.Printf("sbxwaf: cookie-audit ledger enabled → %s", *cookieAuditLog)
	}

	// Task 6.1: response media cache. Disabled when --media-cache-dir is empty.
	var mediaCache *MediaCache
	if *mediaCacheDir != "" {
		mediaCache = NewMediaCache(*mediaCacheDir)
		log.Printf("sbxwaf: media-cache enabled → %s (maxObj=16MiB, maxTotal=2GiB)", *mediaCacheDir)
	}

	// #747: non-attacker visit statistics. Disabled when --visits-stats is empty.
	var visits *VisitStats
	if *visitsStats != "" {
		visits = NewVisitStats(*visitsStats)
		log.Printf("sbxwaf: visit-stats enabled → %s (flush %s)", *visitsStats, visitFlushInterval)
	}

	// #4529 : journal d'accès des amonts directs. Coupé quand --direct-access-log est vide.
	var accesDirect *AccesDirect
	if *accesDirectLog != "" {
		accesDirect = NewAccesDirect(*accesDirectLog, *accesDirectNginx)
		log.Printf("sbxwaf: direct-access log enabled → %s (nginx local : %s)", *accesDirectLog, *accesDirectNginx)
	}

	// #896 Task 15: per-vhost scale-to-zero signal emitter. Disabled when
	// --vhost-signals is empty.
	var vhostSignals *VhostSignals
	if *vhostSignalsFile != "" {
		vhostSignals = NewVhostSignals(*vhostSignalsFile)
		log.Printf("sbxwaf: vhost-signals enabled → %s (flush %s)", *vhostSignalsFile, vhostSignalsFlushInterval)
	}

	// #1080 phase G : règles adaptatives par vhost. Désactivé si vide. Un profil
	// mal formé NE crashe PAS le WAF (la protection doit tenir) : la phase G
	// reste désactivée — aucune suppression, donc plus strict, jamais moins — et
	// l'opérateur voit l'erreur.
	var profils *VhostProfiles
	if *vhostProfiles != "" {
		if p, err := chargerVhostProfiles(*vhostProfiles); err != nil {
			log.Printf("sbxwaf: vhost-profiles ILLISIBLE (%s) — phase G et capture PHP2Shell désactivées : %v",
				*vhostProfiles, err)
		} else {
			profils = p
			log.Printf("sbxwaf: vhost-profiles chargé → %s (phase G active)", *vhostProfiles)
		}
	}
	// #3741 : relecture à chaud, seulement si le premier chargement a réussi
	// (sinon la phase G reste désactivée jusqu'au redémarrage, comme avant).
	profilsWatch := surveillerVhostProfiles(*vhostProfiles, profils)
	// #3257 (I3) : ce que couvre la capture PHP2Shell, dit une fois au démarrage.
	log.Print(ligneArmementPHP(profils))

	// #1240 : le journal de menaces émet aussi (fire-and-forget) vers sbx-actord.
	// Émission désactivable (--actor-socket ""); si actord est absent, les
	// enveloppes sont déposées sans jamais ralentir le WAF.
	tl := NewThreatLog(*threatLog)
	var emitter *emit.Emitter // partagé avec le capteur pare-feu (#2240)
	var geo *Geo
	if *actorSocket != "" {
		emitter = emit.New(*actorSocket, 8192)
		tl.SetEmitter(emitter)
		if g := NewGeo(*geoipPath); g != nil {
			geo = g
			tl.SetGeo(g)
			defer g.Close()
		}
		defer emitter.Close()
		log.Printf("sbxwaf: Actor Intelligence — émission vers %s (fire-and-forget)", *actorSocket)
	}

	// #3919 : annuaire de réseaux, câblé INDÉPENDAMMENT de --actor-socket (le
	// journal en profite même sans actord). Rechargé au SIGHUP et toutes les
	// 24 h : une base ASN mise à jour est prise sans redémarrer le WAF.
	var annuaire *reseau.Annuaire
	if *geoipASN != "" {
		ann := reseau.Ouvrir(*geoipASN, cheminsCatalogues(*reseauxClasses)...)
		annuaire = ann
		tl.SetReseau(ann)
		defer ann.Close()
		hupReseau := make(chan os.Signal, 1)
		signal.Notify(hupReseau, syscall.SIGHUP)
		go func() {
			tic := time.NewTicker(24 * time.Hour)
			defer tic.Stop()
			for {
				select {
				case <-hupReseau:
				case <-tic.C:
				}
				ann.Recharger()
			}
		}()
	}

	srv := &Server{
		upstreamTimeout: *upstreamTimeout,
		transport:       sharedTransport,
		// Task 3.2: graduated ban (window=300s, threshold=3, matches Python
		// BAN_WINDOW=300 / BAN_THRESHOLD=3 from secubox_waf.py lines 82-83).
		ban: NewBan(300*time.Second, 3),
		// escalate mode: separate long-window counter (default 24h/3).
		escalateBan:     NewBan(*escalateWindow, *escalateThreshold),
		escalateFenetre: *escalateWindow,
		// Task 3.2: append-only threat log (+ émission Actor Intelligence).
		threatLog:   tl,
		publics:     construitPublics(*publicsDossiers, *publicsConfig, tl),
		hostAnomaly: *hostAnomaly,
		leurre:      construitLeurre(*honeypot, *honeypotSecret),
		isoles:      nouvelleListeIsoles(*gardeIsoles),
		leurresIP:   nouvelleListeLeurres(*leurresIPChemin),
		decors:      NewDecors(*decorsChemin),
		ja4Header:   *ja4Header,
		// #1080 phase G: profils de service par vhost (nil = désactivé).
		vhostProfiles:      profils,
		vhostProfilesWatch: profilsWatch,
		// Task 5.1: RGPD cookie-audit ledger.
		cookieAudit: cookieAudit,
		// Task 6.1: response media cache.
		mediaCache: mediaCache,
		// #747: non-attacker visit statistics.
		visits: visits,
		// #4529 : journal d'accès des amonts directs.
		accesDirect: accesDirect,
		// #896 Task 15: per-vhost scale-to-zero signal emitter.
		vhostSignals: vhostSignals,
		// #747: first-party host suffixes + Hub origin for the injected health banner.
		widgetHosts:   splitCSV(*widgetHosts),
		leurreBan:     *leurreBan,
		protegees:     protegees,
		widgetExclude: splitCSV(*widgetExclude),
		bannerOrigin:  strings.TrimSpace(*bannerOrigin),
		// Body inspection cap (--max-body-inspect).
		maxBodyInspect: *maxBodyInspectFlag,
		// #3257 : au plus 16 captures multipart simultanées (16 fenêtres).
		capturesMultipart:  make(chan struct{}, capturesMultipartMax),
		capturesUrlencoded: make(chan struct{}, capturesUrlencodedMax),
		// #3273, R-NC1 : 5 appels par 1 200 s (nextcloud/server#62091), mémoire bornée.
		appelsFederes: nouveauCompteurFenetre(federationPeriode, federationGarde, federationIPMax),
		// Trusted-host skip (--waf-skip-hosts): mirrors Python whitelist.
		trustedHosts: parseTrustedHosts(*wafSkipHosts),
		// Meme analyseur : un hote est un hote, et deux facons de les lire
		// finiraient par diverger sur la casse ou le port.
		skipBodyHosts: parseTrustedHosts(*wafSkipBodyHosts),
	}
	// Un leurre servi sur un chemin-appât d'un VRAI vhost bannit à son tour (#2240) : sans cela, l'attaquant leurré restait libre de continuer.
	srv.leurre.surTouche = func(ip string, f familleSonde) { srv.banLeurre(ip, "appat", "medium", 0) }
	// #3723 : le leurre des adresses leurrées sert toujours (le geste vaut décision), --honeypot ou non.
	srv.leurreIP = leurrePourIP(srv.leurre, *honeypotSecret)
	if srv.leurresIP != nil {
		// Lignes leurre_redirige bornées par adresse ; le reliquat est soldé chaque minute (somme de `servies` exacte).
		srv.journalLeurres = NewJournalLeurres()
		go func() {
			for range time.Tick(time.Minute) {
				srv.viderLeurres()
			}
		}()
	}
	log.Printf("sbxwaf: ban window=300s threshold=3; threat-log=%s", *threatLog)
	log.Printf("sbxwaf: body-inspect cap=%d bytes; trusted-skip hosts=%d; body-skip hosts=%d",
		*maxBodyInspectFlag, len(srv.trustedHosts), len(srv.skipBodyHosts))

	// Ban nft natif (#1070 phase B). Autonome : le
	// drop nft est effectif de façon autonome, persiste au restart (journal) et
	// se retire à l'échéance (timeout nft). Ensure en échec (CAP_NET_ADMIN, nft figé) : rien
	// n'est banni, l'état le dit (actif=false) et la veille retente toutes les 30 s (#3932).
	if *nftBanEnabled {
		store := NewBanStore(*banStore)
		nb := NewNftBanner(*nftPath, *nftTable, *nftBanDuration, store)
		nb.etatFichier = *nftEtat
		nb.protegees = protegees
		nb.audit = "/var/log/secubox/waf/audit.log"
		// Robots d'indexation vérifiés (crawlers.go) : jamais bannis. La repose ne consulte que leur mémoire, sans DNS (#3930).
		nb.robots = NewCrawlers()
		if annuaire != nil {
			nb.robotPlausible = func(ip string) bool { return asnMoteurs[annuaire.Classer(ip).ASN] }
		}
		srv.nftBan = nb
		if dejaLa, err := nb.EnsureDemarrage(); err != nil {
			log.Printf("sbxwaf: ban nft natif PAS EN PLACE (%v) — aucun ban n'est appliqué ; nouvel essai toutes les 30 s", err)
			nb.noterEchec(err.Error())
			nb.EcrireEtat() // actif=false : le tableau de bord le dit, au lieu d'afficher « 0 ban »
		} else {
			// Les bans du journal. Ensembles déjà dans le noyau (redémarrage) : il les applique, le service ne les attend pas.
			// Table neuve (démarrage de la box, pare-feu rechargé) : 3 s au plus, la repose finit en arrière-plan.
			attente := 3 * time.Second
			if dejaLa {
				attente = 0
			}
			if n, fini := nb.PremiereRepose(attente); fini {
				log.Printf("sbxwaf: ban nft natif activé (table inet %s, durée %s, %d ban(s) rechargé(s))",
					*nftTable, *nftBanDuration, n)
			} else {
				log.Printf("sbxwaf: ban nft natif activé (table inet %s, durée %s, rechargement des bans en arrière-plan)",
					*nftTable, *nftBanDuration)
			}
		}
		// Veille (#1693) : la table ne vit que dans le noyau, et tout
		// rechargement du pare-feu (`flush ruleset`) l'efface. Toutes les 30 s
		// on vérifie qu'elle bloque encore — sinon recréée et bans du journal
		// ré-appliqués ; toutes les 2 min les bans actifs sont ré-affirmés
		// (un `flush set` vide l'ensemble sans toucher la chaîne). Le retrait
		// à l'échéance reste assuré par le timeout nft du noyau.
		// Bans déjà posés sur des robots vérifiés : levés en arrière-plan, à débit DNS borné (nftban_robots.go).
		nb.QuandPret(func() { go nb.VeillerRobots(time.Hour) })
		go nb.Veiller(30*time.Second, 2*time.Minute)
		// #3816 : journal compacté après le premier Reload (ne retarde pas le démarrage), puis chaque heure.
		go store.VeillerCompactage(CompactageBans{Fenetre: *banStoreFenetre, ArchivesMois: *banStoreArchives, Seuil: *banStoreSeuil},
			*banStoreCompactage)
		// Ban automatique piloté par Actor Intelligence : garde-fous dans actorban.go. « off » par défaut ; « propose » n'applique rien.
		if *actorBanMode == "propose" || *actorBanMode == "auto" {
			ab := NewActorBan(*actorProps, *actorBanMode, store, nb)
			ab.etat = *actorBanEtat
			ab.minBans = *actorBanMin
			ab.maxParHeure = *actorBanMaxHeure
			ab.protegees = protegees
			nb.QuandPret(func() { go ab.Veiller(time.Minute) })
			log.Printf("sbxwaf: actor-ban mode=%s (min=%d sanctions locales, plafond=%d/h, source=%s)", *actorBanMode, *actorBanMin, *actorBanMaxHeure, *actorProps)
		}
		// Capteur pare-feu (#2240) : lit l'ensemble nft des paquets rejetés, émet vers actord ; sans --actor-socket il n'a nulle part où écrire.
		if *scanSensor {
			if emitter == nil {
				log.Printf("sbxwaf: capteur pare-feu demandé mais --actor-socket est vide : désactivé")
			} else {
				ss := NewScanSensor(nb.runner, emitter)
				ss.seuil = *scanSeuil
				ss.protegees = protegees
				ss.geo = geo
				nb.QuandPret(func() { go ss.Veiller(30 * time.Second) })
				log.Printf("sbxwaf: capteur pare-feu actif (balayage = %d ports distincts en 10 min, relecture 30 s)", *scanSeuil)
			}
		}
		// Ban des campagnes (#2238) : garde-fous dans campagneban.go ; mêmes plages protégées que le ban d'acteurs.
		if *campagneBanMode == "propose" || *campagneBanMode == "auto" {
			cb := NewCampagneBan(*threatLog, *campagneBanMode, store, nb)
			cb.etat = *campagneBanEtat
			cb.maxParHeure = *campagneBanMaxHeure
			cb.protegees = protegees
			nb.QuandPret(func() { go cb.Veiller(5 * time.Minute) })
			log.Printf("sbxwaf: campagne-ban mode=%s (plafond=%d/h, journal=%s)", *campagneBanMode, *campagneBanMaxHeure, *threatLog)
		}
		// Campagnes à rotation (#3919) : garde-fous dans rotation.go ; mêmes plages protégées ; sans annuaire, aucune campagne ne s'établit.
		if *rotationMode == "propose" || *rotationMode == "auto" {
			// Un SEUL processus porte le détecteur : ailleurs, la page et ses ressources seraient vues séparément, et un vrai visiteur passerait pour muet.
			if err := verrouillerRotation(*rotationEtat); err != nil {
				log.Printf("sbxwaf: rotation DÉSACTIVÉE — %v", err)
				*rotationMode = "off"
			}
		}
		if *rotationMode == "propose" || *rotationMode == "auto" {
			var cl classeur
			if annuaire != nil {
				cl = annuaire
			}
			rot := NewRotation(RotationConfig{Mode: *rotationMode, Verdict: *rotationVerdict, MaxParHeure: *rotationMaxHeure,
				Etat: *rotationEtat, Audit: "/var/log/secubox/waf/audit.log", Protegees: protegees,
				SortiesTor: *rotationSortiesTor}, nb, cl)
			if nb.robots != nil {
				rot.SetRobots(nb.robots.VerifieSur)
			}
			if srv.threatLog != nil {
				rot.SetJournal(srv.threatLog.Record)
			}
			// Arrêt du service (RuntimeMaxSec, mise à jour) : la mémoire des navigateurs est écrite, puis le signal reprend son effet ordinaire.
			arret := make(chan os.Signal, 1)
			signal.Notify(arret, syscall.SIGTERM)
			go func() {
				<-arret
				rot.EcrireMemoire(time.Now())
				signal.Reset(syscall.SIGTERM)
				_ = syscall.Kill(os.Getpid(), syscall.SIGTERM)
			}()
			srv.rotation = rot
			nb.QuandPret(func() { go rot.Veiller(2 * time.Second) }) // avant : verdicts en attente bornés, puis abandonnés
			log.Printf("sbxwaf: rotation mode=%s verdict=%s (plafond=%d/h, annuaire=%t, sorties Tor=%s)", *rotationMode, rot.cfg.Verdict,
				*rotationMaxHeure, annuaire != nil, *rotationSortiesTor)
		}
		// Échelle de réponse (#2274) : mesures d'actord appliquées aux requêtes ; le ban passe par le même banneur nft. La quarantaine du LAN est celle du NAC.
		if *mesuresMode == "propose" || *mesuresMode == "auto" {
			mw := NewMesuresWAF(*mesuresFichier, *mesuresMode, store, nb)
			mw.etat = "/var/lib/secubox/waf/mesures-etat.json"
			mw.preuves = *mesuresPreuves
			mw.protegees = protegees
			mw.robots = nb.robots
			mw.maxBansHeure = *mesuresMaxBans
			srv.mesures = mw
			nb.QuandPret(func() { go mw.Veiller(15 * time.Second) })
			log.Printf("sbxwaf: échelle de réponse mode=%s (fichier=%s, plafond bans=%d/h)", *mesuresMode, *mesuresFichier, *mesuresMaxBans)
		}
		// Kill switch logique (#2240, phase 4) : réévaluation des bans à l'échéance (reevaluation.go).
		if *reevaluation == "propose" || *reevaluation == "auto" {
			rv := NewReeval(nb, store, *reevaluation, *reevalPreuves)
			rv.seuil = *reevalSeuil
			rv.plancher = func(cat string) time.Duration {
				if srv.rules == nil {
					return 0
				}
				_, d := srv.rules.ParamsBan(cat)
				return d
			}
			nb.QuandPret(func() { go rv.Veiller(30 * time.Second) })
			log.Printf("sbxwaf: réévaluation des bans mode=%s (seuil=%d paquets, preuves=%s)", *reevaluation, *reevalSeuil, *reevalPreuves)
		}
		// SIGHUP : `systemctl reload secubox-waf-ng`, propagé depuis
		// nftables.service (ReloadPropagatedFrom) — réparation immédiate au
		// lieu d'attendre la veille. Revérifié 3 s plus tard : l'ordre entre
		// le rechargement du pare-feu et celui-ci n'est pas garanti.
		hup := make(chan os.Signal, 1)
		signal.Notify(hup, syscall.SIGHUP)
		go func() {
			for range hup {
				go nb.Reparer("rechargement signalé") // la repose ne retarde pas la seconde vérification
				time.AfterFunc(3*time.Second, func() { nb.Reparer("rechargement signalé") })
			}
		}()
	}
	// #4083/#4084 : compteurs de volume. propose = journal seulement ; auto = décision graduée par l'échelle de mesures existante.
	switch *volumeMode {
	case "off":
	case "propose", "auto":
		seuils, ok := ProfilsVolume[*volumeProfil]
		if !ok {
			log.Fatalf("sbxwaf: --volume-profil inconnu : %q (maison | pro | fai)", *volumeProfil)
		}
		// Ouvert, écrit et refermé à chaque ligne (rares) : la rotation par renommage (logrotate.d/secubox-waf) n'a rien à rouvrir.
		j := journalAjout(*volumeJournal)
		vol := NewVolume(*volumeProfil, seuils, 0, protegees, j)
		if srv.nftBan != nil && srv.nftBan.robots != nil {
			vol.SetRobots(srv.nftBan.robots.VerifieSur)
		}
		if *volumeMode == "auto" {
			if srv.mesures == nil || srv.mesures.mode != "auto" {
				log.Printf("sbxwaf: volume auto DEMANDÉ mais --mesures n'est pas en auto : volume ramené en propose (rien d'appliqué)")
			} else {
				var signal func(ThreatRecord)
				if srv.threatLog != nil {
					signal = srv.threatLog.Record
				}
				vol.SetAppliquer(srv.mesures.PoserLocale, signal)
				// #4085 : fermeture lue à l'appel (le défi de calcul est créé plus bas) ; sans --defi-calcul, MarquerSurcharge sur nil ne fait rien.
				vol.SetSurcharge(func(h, r string, d time.Duration) { srv.defiCalcul.MarquerSurcharge(h, r, d) })
			}
		}
		srv.volume = vol
		// #4086 : profil et seuils du fichier, relus à chaud (dernier bon connu) ; absent = le profil de la ligne de commande.
		go vol.VeillerConfig(*volumeConfig, "/var/log/secubox/waf/audit.log", 30*time.Second)
		go func() {
			for range time.Tick(time.Minute) {
				if err := vol.EcrireEtat(*volumeEtat); err != nil {
					log.Printf("sbxwaf: volume — état : %v", err)
				}
			}
		}()
		log.Printf("sbxwaf: volume mode=%s profil=%s seuils=%+v", vol.Mode, *volumeProfil, seuils)
	default:
		log.Fatalf("sbxwaf: --volume %q : off | propose | auto", *volumeMode)
	}
	// #4021 : défi de calcul. Ban par insistance seulement, par la pose existante (Epargne) ; nft absent = défis sans ban.
	if *defiCalculFichier != "" {
		dc := NewDefiCalcul(*defiCalculFichier, lireCleDefi(*defiCalculCle))
		dc.protegees = protegees
		dc.ja4 = srv.lireJA4
		dc.journal = func(rec ThreatRecord) {
			if srv.threatLog != nil {
				srv.threatLog.Record(rec)
			}
		}
		if srv.nftBan != nil {
			dc.banneur, dc.epargne = srv.nftBan, srv.nftBan.Epargne
			if srv.nftBan.robots != nil {
				dc.robots = srv.nftBan.robots
			}
		}
		srv.defiCalcul = dc
		if srv.mesures != nil {
			srv.mesures.calcul = dc // un laissez-passer du défi de calcul vaut aussi pour la mesure CHALLENGE d'actord
		}
	}
	// #3820 : journaux de preuves bornés, quel que soit le mode (un journal d'un mode repassé à off est compacté aussi).
	// Bornes de lecture de l'API du WAF : fin de 8 Mio (/mesures), 5 000 dernières lignes (/reevaluations).
	go VeillerCompactageJournaux([]JournalPreuves{
		{Chemin: *mesuresPreuves, Prefixe: "mesures", MinOctets: octetsLusMesures},
		{Chemin: *reevalPreuves, Prefixe: "reevaluations", MinLignes: lignesLuesReevaluations},
	}, CompactageJournal{Fenetre: *preuvesFenetre, ArchivesMois: *preuvesArchives, Seuil: *preuvesSeuil}, *banStoreCompactage)

	// Wire in the WAF rules engine when --rules is provided.
	if *rules != "" {
		srv.rules = LoadRules(*rules)
		log.Printf("sbxwaf: WAF rules loaded from %s", *rules)
	}

	// Wire in the real Routes loader when --routes is provided.
	if *routesFile != "" {
		r := LoadRoutes(*routesFile, sharedTransport)
		// Task 5.1: inject cookie audit so Routes-built proxies also record cookies.
		r.cookieAudit = cookieAudit
		r.publics = srv.publics // #4157
		r.widgetHosts = srv.widgetHosts
		r.widgetExclude = srv.widgetExclude
		r.bannerOrigin = srv.bannerOrigin
		// #746: let the cached proxies hand a refused on-demand upstream to
		// the waker. Wired here even though srv.onDemand is set further down —
		// the hook reads srv.onDemand at request time, never at wiring time,
		// so the order of these two blocks does not matter.
		r.onUpstreamError = srv.wakeUpstreamFailure
		srv.routes = r
		srv.routeLookup = r.Lookup
		log.Printf("sbxwaf: routes loaded from %s (%d entries)", *routesFile, func() int {
			r.mu.RLock()
			n := len(r.entries)
			r.mu.RUnlock()
			return n
		}())
		// #4244 : SIGHUP force la relecture des routes ET des amonts TLS (échange atomique,
		// ancien jeu gardé sur erreur). Toujours enregistré quand --routes est donné : un
		// SIGHUP n'arrête plus sbxwaf (#2629), même sans le réparateur nft plus haut.
		ecouterSIGHUPRoutes(r)
	} else {
		// No routes file: answer 421 to every request (smoke-test / dev mode).
		srv.routeLookup = func(host string) (string, int, bool) {
			return "", 0, false
		}
	}

	// #896: wire the on-demand vhosts set when --on-demand-vhosts is provided.
	// Disabled (nil) means the handler's waker branch never triggers — an
	// unmapped host always gets 421, exactly as before this feature existed.
	if *hotesLocauxFichier != "" {
		srv.hotesLocaux = LoadOnDemand(*hotesLocauxFichier)
	}
	if *onDemandVhosts != "" {
		srv.onDemand = LoadOnDemand(*onDemandVhosts)
		log.Printf("sbxwaf: on-demand vhosts loaded from %s", *onDemandVhosts)
	}

	// CA load is lazy: skip if flags are empty (dev mode / no TLS forging needed).
	if *caCert != "" || *caKey != "" {
		if *caCert == "" || *caKey == "" {
			log.Fatal("sbxwaf: --ca-cert and --ca-key must both be provided together")
		}
		ca, err := forge.LoadCA(*caCert, *caKey)
		if err != nil {
			log.Fatalf("sbxwaf: load CA: %v", err)
		}
		srv.ca = ca
		log.Printf("sbxwaf: CA loaded from %s", *caCert)
	}

	httpSrv := &http.Server{
		Handler:           srv.handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	// SIGUSR1 : PURGE du cache média — fraîcheur immédiate après un déploiement
	// d'assets. Un `?v=` sur l'adresse suffit pour un asset versionné (nouvelle
	// clé de cache) ; le signal couvre les assets NON versionnés (le « vieux
	// skin » qui persistait jusqu'à la fin du TTL d'une heure). À brancher dans
	// le flux de déploiement : `systemctl kill -s SIGUSR1 secubox-waf-ng`.
	if srv.mediaCache != nil {
		purge := make(chan os.Signal, 1)
		signal.Notify(purge, syscall.SIGUSR1)
		go func() {
			for range purge {
				if n, err := srv.mediaCache.Purge(); err != nil {
					log.Printf("sbxwaf: purge du cache média (SIGUSR1) : %d effacées, erreur disque : %v", n, err)
				} else {
					log.Printf("sbxwaf: cache média purgé sur SIGUSR1 — %d entrées effacées", n)
				}
			}
		}()
	}

	log.Printf("sbxwaf: listening on %s", *listen)
	if err := httpSrv.Serve(ecoute); err != nil {
		log.Fatalf("sbxwaf: %v", err)
	}
}
