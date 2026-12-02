// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
//
// SecuBox-Deb :: toolbox-ng :: sbxwaf — haproxy-routes.json loader
//
// Implements Routes: a hot-reloadable, RW-locked map of
//
//	host → backend(ip, port, *httputil.ReverseProxy)
//
// JSON shape (matches the production haproxy-routes.json):
//
//	{ "domain.example.com": ["127.0.0.1", 3000], … }
//
// Malformed entries (wrong JSON type, missing/bad port) are skipped without
// panicking. Lookup lowercases and strips the port from the caller-supplied
// host before the map probe, matching what the handler already does to
// req.Host.
//
// Performance: a *httputil.ReverseProxy is constructed once per backend
// ip:port at load/reload time (never per-request). The shared *http.Transport
// is injected from the Server so all proxied connections share the same
// connection pool. Proxies are keyed by "ip:port" in a separate sync.Map so
// that entries with the same backend but different virtual-host names share
// one proxy instance.
//
// Rechargement à chaud (#4244) : Maybe() compare le mtime de
// haproxy-routes.json ET de amonts-tls.json (un amont TLS seul changé est
// relu) ; Recharger() force la relecture (SIGHUP, `systemctl reload`). Les
// deux fichiers sont lus ensemble puis échangés d'un bloc sous le verrou ; un
// fichier présent mais illisible (JSON cassé) garde l'ancien jeu complet, dit
// au journal — jamais une table vidée par une écriture à moitié faite.
//
// Amont TLS déclaré (#4239) : fichier voisin amonts-tls.json, relu à chaque
// rechargement des routes (le relais réécrit les routes juste après lui) :
//
//	{ "dmz.gk7.secubox.in": {"verifier": false}, "x.example": {"sni": "x.lan"} }
//
// Un hôte qui y figure est relayé en HTTPS vers son ip:port. "verifier"
// (défaut true) : false accepte un certificat auto-signé, pour CETTE route
// seulement (transport dédié, jamais le transport partagé). "sni" (défaut :
// le nom public) : nom présenté et vérifié. L'en-tête Host envoyé à l'amont
// reste le nom public (les redirections de l'appareil restent sur ce nom).
// Hôte absent du fichier = HTTP comme avant ; fichier absent = aucun amont TLS.
package main

import (
	"crypto/tls"
	"encoding/json"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"fmt"
	"github.com/CyberMind-FR/secubox-deb/secubox-toolbox-ng/internal/reload"
)

// routeEntry holds the resolved backend for one virtual host.
type routeEntry struct {
	ip    string
	port  int
	proxy *httputil.ReverseProxy
}

// Routes is a hot-reloadable, RW-locked map of bare hostname → routeEntry.
// Create with LoadRoutes; call Lookup on the hot path; call Maybe() (or embed
// in a reload-driven ticker) to pick up on-disk changes.
type Routes struct {
	mu      sync.RWMutex
	entries map[string]routeEntry // key: lowercased bare hostname

	// proxyCache deduplices *httputil.ReverseProxy instances across entries that
	// share the same ip:port backend. Key: "ip:port" string. This map is only
	// written by loadRoutes (called from within the reload mutex), so no
	// additional locking is needed for writes; reads happen under mu.RLock.
	proxyCache sync.Map // map[string]*httputil.ReverseProxy

	// transport is shared across all proxied connections (set once at
	// construction; nil means httputil uses its default transport, which is
	// fine for tests that don't inject one).
	transport http.RoundTripper

	// cookieAudit is the Task 5.1 RGPD ledger. When non-nil, every
	// ModifyResponse built by buildEntries calls Record. Set once at
	// LoadRoutes time; never mutated afterwards.
	cookieAudit *CookieAudit

	// publics (#4157) : fichiers publics par défaut sur 404 de l'amont et
	// lecture de robots.txt. Lu à chaque réponse (câblé dans main après LoadRoutes).
	publics *Publics

	// #747: first-party host suffixes + Hub origin for the injected SecuBox health
	// banner. Read inside ModifyResponse; set in main() after LoadRoutes.
	widgetHosts []string
	// widgetExclude : applications tierces non injectees. Elles restent
	// inspectees et protegees — seul le bandeau s'arrete.
	widgetExclude []string
	bannerOrigin  string

	// #746: onUpstreamError, when non-nil, gets first refusal on an upstream
	// failure before the themed error page is written. It returns true when it
	// has fully answered the request (the caller must then write nothing).
	//
	// This is the seam that lets the scale-to-zero wake path reach the cached
	// proxies' ErrorHandler, which is built here in buildEntries where the
	// *Server — and therefore its on-demand set and waker proxy — is not in
	// scope. Set in main() after LoadRoutes; read inside the closure at request
	// time, never captured, so hot-reloaded proxies see it too.
	onUpstreamError func(w http.ResponseWriter, req *http.Request, code int, host string) bool

	// #4244 : suivi des deux fichiers relus ensemble (routes + amonts TLS).
	path        string
	rechargeMu  sync.Mutex // sérialise Maybe/Recharger
	mtimeRoutes int64
	mtimeAmonts int64
}

// amontTLS : route relayée en HTTPS (#4239).
type amontTLS struct {
	verifier bool   // false : certificat de l'amont non vérifié (auto-signé), pour cette route seule
	sni      string // nom TLS présenté ; vide = nom public de la route
}

// NomAmontsTLS : fichier voisin de haproxy-routes.json.
const NomAmontsTLS = "amonts-tls.json"

var sniRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$`)

// cheminAmontsTLS : le fichier des amonts TLS, dans le dossier des routes.
func cheminAmontsTLS(routes string) string {
	return filepath.Join(filepath.Dir(routes), NomAmontsTLS)
}

// chargerAmontsTLS lit amonts-tls.json ; absent ou illisible = aucun amont TLS
// (l'entrée invalide est ignorée et dite au journal, jamais devinée).
func chargerAmontsTLS(chemin string) map[string]amontTLS {
	out, err := lireAmontsTLS(chemin)
	if err != nil {
		log.Printf("sbxwaf/routes: %s illisible, aucun amont TLS : %v", chemin, err)
		return map[string]amontTLS{}
	}
	return out
}

// lireAmontsTLS : absent = vide sans erreur ; présent mais illisible = erreur
// (le rechargement garde alors l'ancien jeu, #4244).
func lireAmontsTLS(chemin string) (map[string]amontTLS, error) {
	out := map[string]amontTLS{}
	data, err := os.ReadFile(chemin)
	if os.IsNotExist(err) {
		return out, nil
	}
	if err != nil {
		return nil, err
	}
	var brut map[string]map[string]json.RawMessage
	if err := json.Unmarshal(data, &brut); err != nil {
		return nil, err
	}
	for hote, champs := range brut {
		hote = strings.ToLower(strings.TrimSpace(hote))
		a := amontTLS{verifier: true}
		ok := hote != ""
		for cle, v := range champs {
			switch cle {
			case "verifier":
				ok = ok && json.Unmarshal(v, &a.verifier) == nil
			case "sni":
				ok = ok && json.Unmarshal(v, &a.sni) == nil && sniRe.MatchString(a.sni)
			default:
				ok = false
			}
		}
		if !ok {
			log.Printf("sbxwaf/routes: amont TLS %q ignoré (attendu {\"verifier\": bool, \"sni\": nom})", hote)
			continue
		}
		out[hote] = a
	}
	return out, nil
}

// transportTLS : transport DÉDIÉ à une route en HTTPS, cloné du partagé
// (délais, pool) ; le partagé n'est jamais modifié.
func transportTLS(base http.RoundTripper, sni string, verifier bool) http.RoundTripper {
	var t *http.Transport
	if b, ok := base.(*http.Transport); ok && b != nil {
		t = b.Clone()
	} else {
		t = http.DefaultTransport.(*http.Transport).Clone()
	}
	t.TLSClientConfig = &tls.Config{ServerName: sni, InsecureSkipVerify: !verifier, MinVersion: tls.VersionTLS12} //nolint:gosec // #4239 : déclaré par route
	return t
}

// chargeRoutes : routes + amonts TLS, lus ensemble à chaque rechargement.
type chargeRoutes struct {
	routes map[string][2]string
	tls    map[string]amontTLS
}

// loadRoutesJSON parses the haproxy-routes.json format into a map.
// Malformed entries are skipped (logged at DEBUG level) without panicking.
// Returns nil on a fatal parse error (unreadable file / root JSON syntax).
func loadRoutesJSON(path string) map[string][2]string {
	out, err := lireRoutesJSON(path)
	if err != nil {
		log.Printf("sbxwaf/routes: parse %s: %v", path, err)
		return map[string][2]string{}
	}
	return out
}

// lireRoutesJSON : absent = table vide sans erreur ; présent mais illisible
// (lecture, JSON racine) = erreur, pour que le rechargement garde l'ancien jeu.
func lireRoutesJSON(path string) (map[string][2]string, error) {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return map[string][2]string{}, nil
	}
	if err != nil {
		return nil, err
	}

	// Parse as map[string]json.RawMessage so we can inspect each value.
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, err
	}

	out := make(map[string][2]string, len(raw))
	for host, val := range raw {
		host = strings.ToLower(strings.TrimSpace(host))
		if host == "" {
			continue
		}

		// Expect a 2-element JSON array: ["ip", port].
		var arr []json.RawMessage
		if err := json.Unmarshal(val, &arr); err != nil || len(arr) < 2 {
			log.Printf("sbxwaf/routes: skipping %q: not a 2-element array", host)
			continue
		}

		var ip string
		if err := json.Unmarshal(arr[0], &ip); err != nil || ip == "" {
			log.Printf("sbxwaf/routes: skipping %q: bad ip field", host)
			continue
		}

		// Port may be encoded as a JSON number or a string.
		var portStr string
		var portNum float64
		if err := json.Unmarshal(arr[1], &portNum); err == nil {
			portStr = strconv.Itoa(int(portNum))
		} else if err := json.Unmarshal(arr[1], &portStr); err != nil {
			log.Printf("sbxwaf/routes: skipping %q: bad port field", host)
			continue
		}
		// Validate port range.
		p, err := strconv.Atoi(portStr)
		if err != nil || p <= 0 || p > 65535 {
			log.Printf("sbxwaf/routes: skipping %q: port %q out of range", host, portStr)
			continue
		}

		out[host] = [2]string{ip, portStr}
	}
	return out, nil
}

// buildEntries converts a parsed map into routeEntry values, reusing existing
// proxy instances from proxyCache where the backend ip:port is unchanged.
func (r *Routes) buildEntries(parsed map[string][2]string, amonts ...map[string]amontTLS) map[string]routeEntry {
	entries := make(map[string]routeEntry, len(parsed))
	var tlsAmonts map[string]amontTLS
	if len(amonts) > 0 {
		tlsAmonts = amonts[0]
	}
	for host, pair := range parsed {
		ip, portStr := pair[0], pair[1]
		key := net.JoinHostPort(ip, portStr)
		scheme, transport := "http", r.transport
		if a, ok := tlsAmonts[host]; ok {
			sni := a.sni
			if sni == "" {
				sni = host
			}
			scheme, transport = "https", transportTLS(r.transport, sni, a.verifier)
			// Jamais partagé avec une route HTTP ni une autre réglage TLS.
			key = "https|" + key + "|" + sni + "|" + strconv.FormatBool(a.verifier)
			if !a.verifier {
				log.Printf("sbxwaf/routes: %s → https://%s (certificat de l'amont NON vérifié, déclaré)", host, net.JoinHostPort(ip, portStr))
			}
		}

		// Reuse proxy from cache if already built for this backend.
		var proxy *httputil.ReverseProxy
		if v, ok := r.proxyCache.Load(key); ok {
			proxy = v.(*httputil.ReverseProxy)
		} else {
			port, _ := strconv.Atoi(portStr)
			target := &url.URL{
				Scheme: scheme,
				Host:   net.JoinHostPort(ip, strconv.Itoa(port)),
			}
			// Director par défaut : seul l'URL change, req.Host (nom public) est gardé.
			p := httputil.NewSingleHostReverseProxy(target)
			p.Transport = transport
			// ModifyResponse stamps the WAF sentinel header (mirrors handler's
			// inline proxy; centralised here so cached proxies also stamp it).
			// Task 5.1: also records Set-Cookie headers to the RGPD ledger.
			// We read r.cookieAudit inside the closure (not captured at buildEntries
			// call time) so that the audit wired in main() after LoadRoutes is
			// visible to both startup-built and hot-reload-built proxies.
			p.ModifyResponse = func(resp *http.Response) error {
				resp.Header.Set("X-SecuBox-WAF", "inspected")
				reqHost := ""
				if resp.Request != nil {
					reqHost = resp.Request.Host
				}
				if ca := r.cookieAudit; ca != nil {
					ca.Record(reqHost, resp.Request, resp)
				}
				// #4157 : défaut servi sur 404 d'un fichier public (pas de widget sur du texte).
				if r.publics.Remplacer(resp) {
					return nil
				}
				// #747: inject the SecuBox health/visit widget on first-party HTML.
				if bare, _, e := net.SplitHostPort(reqHost); e == nil {
					reqHost = bare
				}
				if !amontDuMaillage(ip) { // #1725 : la page d'un autre nœud
					applyWidget(resp, strings.ToLower(reqHost), r.bannerOrigin, r.widgetHosts, r.widgetExclude)
				}
				return nil
			}
			p.ErrorHandler = func(w http.ResponseWriter, req *http.Request, err error) {
				// Task 7.1: themed error pages — mirror the Python error() hook mapping.
				code := upstreamErrorCode(err)
				reqHost := req.Host
				if bare, _, e := net.SplitHostPort(reqHost); e == nil {
					reqHost = bare
				}
				reqHost = strings.ToLower(strings.TrimSpace(reqHost))
				log.Printf("sbxwaf: upstream error host=%s path=%s -> %d: %v", reqHost, req.URL.Path, code, err)
				// #746: give the wake hook first refusal. Read from r at
				// request time, not captured at buildEntries time — same
				// discipline as r.cookieAudit above, so a hook wired in
				// main() after LoadRoutes is visible to proxies built at
				// startup AND to those built by a hot reload.
				if h := r.onUpstreamError; h != nil && h(w, req, code, reqHost) {
					return
				}
				writeErrorPage(w, code, reqHost)
			}
			r.proxyCache.Store(key, p)
			proxy = p
		}

		port, _ := strconv.Atoi(portStr)
		entries[host] = routeEntry{ip: ip, port: port, proxy: proxy}
	}
	return entries
}

// LoadRoutes parses path as a haproxy-routes.json file and returns a *Routes
// ready for Lookup.  A missing or unreadable file yields an empty (but
// functional) Routes — the caller will get ok=false for every Lookup until a
// valid file appears and Maybe() triggers a reload.
//
// transport is the shared *http.Transport (connection pool + dial timeout) that
// every reverse-proxy built at load time — and at each hot-reload — will use.
// Passing nil falls back to http.DefaultTransport gracefully (useful in tests
// that don't care about transport tuning).
func LoadRoutes(path string, transport http.RoundTripper) *Routes {
	if transport == nil {
		transport = http.DefaultTransport
	}
	r := &Routes{transport: transport, path: path}

	// Initial load (un fichier illisible au démarrage = table vide, comme avant).
	r.mtimeRoutes, r.mtimeAmonts = reload.StatMtime(path), reload.StatMtime(cheminAmontsTLS(path))
	parsed := loadRoutesJSON(path)
	r.entries = r.buildEntries(parsed, chargerAmontsTLS(cheminAmontsTLS(path)))
	return r
}

// lireCharge lit routes + amonts TLS ; la moindre erreur de lecture annule tout.
func (r *Routes) lireCharge() (chargeRoutes, error) {
	routes, err := lireRoutesJSON(r.path)
	if err != nil {
		return chargeRoutes{}, fmt.Errorf("%s : %w", r.path, err)
	}
	amonts, err := lireAmontsTLS(cheminAmontsTLS(r.path))
	if err != nil {
		return chargeRoutes{}, fmt.Errorf("%s : %w", cheminAmontsTLS(r.path), err)
	}
	return chargeRoutes{routes: routes, tls: amonts}, nil
}

// recharger : relecture si un des deux fichiers a changé (ou si force) ;
// échange atomique ; erreur = ancien jeu gardé. Renvoie true si échangé.
func (r *Routes) recharger(raison string, force bool) bool {
	r.rechargeMu.Lock()
	defer r.rechargeMu.Unlock()
	mr, ma := reload.StatMtime(r.path), reload.StatMtime(cheminAmontsTLS(r.path))
	if !force && mr == r.mtimeRoutes && ma == r.mtimeAmonts {
		return false
	}
	// Mtimes notés même en échec : pas une relecture par requête ; la
	// prochaine écriture (ou un reload) retente.
	r.mtimeRoutes, r.mtimeAmonts = mr, ma
	c, err := r.lireCharge()
	if err != nil {
		log.Printf("sbxwaf: routes NON rechargées (%s), ancien jeu gardé : %v", raison, err)
		return false
	}
	nouvelles := r.buildEntries(c.routes, c.tls)
	r.mu.Lock()
	r.entries = nouvelles
	r.mu.Unlock()
	log.Printf("sbxwaf: routes reloaded from %s (%d entries, %d amont(s) TLS, %s)", r.path, len(nouvelles), len(c.tls), raison)
	return true
}

// ecouterSIGHUPRoutes : chaque SIGHUP force Recharger (ExecReload de
// secubox-waf-ng). Le canal rendu reçoit un signe après chaque relecture.
func ecouterSIGHUPRoutes(r *Routes) <-chan struct{} {
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	fait := make(chan struct{}, 1)
	go func() {
		for range hup {
			r.Recharger("SIGHUP")
			select {
			case fait <- struct{}{}:
			default:
			}
		}
	}()
	return fait
}

// Recharger force la relecture des routes et des amonts TLS (SIGHUP, #4244).
func (r *Routes) Recharger(raison string) bool {
	return r.recharger(raison, true)
}

// Maybe triggers a hot-reload check — stats the routes file and atomically
// swaps the map if the mtime changed.  Cheap when nothing changed (one stat +
// one time compare).  Call from the request hot path (or from a ticker).
// Mirrors Policy.maybeReload but without the extra Policy-level throttle layer
// since the Watcher's own throttle=0 is intentional for test eagerness; a
// production wrapper can add its own rate gate.
func (r *Routes) Maybe() {
	r.recharger("fichier modifié", false)
}

// Lookup resolves host to a backend (ip, port). host is lowercased and
// port-stripped before the map probe.  Returns ok=false for unmapped hosts.
func (r *Routes) Lookup(host string) (ip string, port int, ok bool) {
	// Normalise: lowercase + strip port.
	h := strings.ToLower(strings.TrimSpace(host))
	if bare, _, err := net.SplitHostPort(h); err == nil {
		h = bare
	}

	r.mu.RLock()
	e, found := r.entries[h]
	r.mu.RUnlock()

	if !found {
		return "", 0, false
	}
	return e.ip, e.port, true
}

// ProxyFor returns the cached *httputil.ReverseProxy for host, or nil if the
// host is not mapped.  Used by the handler to avoid per-request allocation.
func (r *Routes) ProxyFor(host string) *httputil.ReverseProxy {
	h := strings.ToLower(strings.TrimSpace(host))
	if bare, _, err := net.SplitHostPort(h); err == nil {
		h = bare
	}

	r.mu.RLock()
	e, found := r.entries[h]
	r.mu.RUnlock()

	if !found {
		return nil
	}
	return e.proxy
}
