// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"log"
	"net"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/CyberMind-FR/secubox-deb/secubox-toolbox-ng/internal/actor/envelope"
	"github.com/CyberMind-FR/secubox-deb/secubox-toolbox-ng/internal/actor/evidence"
	"github.com/CyberMind-FR/secubox-deb/secubox-toolbox-ng/internal/actor/graph"
	"github.com/CyberMind-FR/secubox-deb/secubox-toolbox-ng/internal/actor/store"
	"github.com/CyberMind-FR/secubox-deb/secubox-toolbox-ng/internal/reseau"
)

// Server porte l'état partagé du démon. Phase 0/1 : SHADOW — on ingère, on
// corrèle et on expose, on ne décide ni n'applique rien (RFC-0013 §11).
type Server struct {
	// leurresPropositions : fichier du cran DECEIVE en mode propose (#4103) ; vide = désactivé.
	leurresPropositions string
	store               *store.Store
	shadow              bool

	// Corrélation en mémoire (reconstruite au démarrage depuis le store).
	mu    sync.Mutex
	graph *graph.Graph
	// Plafond d'evenements rejoues au demarrage — voir rebuild().
	rebuildMax int
	// Hotes qu'aucune route ne sert, APPRIS des etiquettes du capteur : actord
	// ne connait pas la table des routes du WAF, mais le WAF etiquette deja
	// `host_anomaly:unrouted`. Sert a la consolidation par dictionnaire.
	inexistants map[string]bool
	ledger      *evidence.Ledger
	accum       map[string]*actorSignals
	// #3919 : annuaire de réseaux (ASN → classe) et fiches par adresse source
	// (enrichissement.go). annuaire nil = classes « inconnu ».
	annuaire *reseau.Annuaire
	sources  map[string]*ficheSource
	// sourcesMax : plafond des fiches (0 = sourcesMaxDefaut) ; réduit en test.
	sourcesMax int
	// #3936 : compteurs d'activité (activite.go), sous mu ; actChemin vide = aucun instantané.
	act       activite
	actChemin string
	actEcrit  sync.Mutex
	detailT   cacheDetail
	campDetT  tampon[map[string][]*campagne]
	robots    *Robots // robots connus classés à part (#2201) ; le registre est créé à la première observation

	// Clé des identifiants de campagne de la vue réduite (vue.go), tirée au
	// premier usage et gardée en mémoire seulement.
	cleVueOnce sync.Once
	cleVue     []byte

	// Aperçu de la vue d'ensemble, en double tampon (overview.go).
	apercuT   tampon[Apercu]
	paysPasse []PaysPasse // derniers relevés des pays (#3945), sous mu, jamais écrits

	// Stats des 24 dernières heures, en double tampon (handleStats).
	statsT tampon[store.Stats]
	mes    etatsMesures                // mesures de l'échelle de réponse (mesures.go)
	radarT tampon[[]radarActeur]       // synthèse du Radar des acteurs (radar.go)
	evT    tampon[[]envelope.Envelope] // derniers événements, pour les routes d'analyse (analyse.go)

	ingested atomic.Uint64 // enveloppes persistées
	// ecrireLot : ecriture d'un lot (nil = store.IngestLot) ; remplacable en test.
	ecrireLot  func([]*envelope.Envelope) error
	correlated atomic.Uint64 // enveloppes passées par le pipeline de corrélation
	dropped    atomic.Uint64 // rejetées faute de place (backpressure, jamais bloquant)
	invalid    atomic.Uint64 // rejetées par Validate (événements forgés/malformés)
}

// worker draine la file d'ingestion vers le store puis corrèle. C'est la seule
// voie qui écrit sur bbolt.
//
// #3320 : PAR LOTS. Une transaction bbolt synchronisee par evenement, pour le
// magasin puis pour le ledger, coutait deux fsync par requete vue par le WAF.
// Le worker prend ce qui attend dans la file (jusqu'a lotMax, ou lotDelai apres
// le premier evenement), l'ecrit en une transaction, correle chaque evenement
// dans l'ordre, puis fige leurs preuves en une transaction.
func (s *Server) worker(ch <-chan *envelope.Envelope) {
	for {
		e, ok := <-ch
		if !ok {
			return
		}
		lot := []*envelope.Envelope{e}
		delai := time.NewTimer(lotDelai)
	remplir:
		for len(lot) < lotMax {
			select {
			case e, ok := <-ch:
				if !ok {
					break remplir
				}
				lot = append(lot, e)
			case <-delai.C:
				break remplir
			}
		}
		delai.Stop()
		s.traiterLot(lot)
	}
}

const (
	lotMax   = 256
	lotDelai = 200 * time.Millisecond
)

func (s *Server) traiterLot(lot []*envelope.Envelope) {
	ecrire := s.ecrireLot
	if ecrire == nil {
		ecrire = s.store.IngestLot
	}
	if err := ecrire(lot); err != nil {
		// #3321 : un lot refuse est rejoue evenement par evenement — un seul
		// evenement fautif ne fait pas perdre les autres.
		log.Printf("actord: ingest (lot de %d, rejoue un par un) : %v", len(lot), err)
		for _, e := range lot {
			if err := s.store.Ingest(e); err != nil {
				log.Printf("actord: ingest: %v", err)
				continue
			}
			s.ingested.Add(1)
			s.correlate(e)
		}
		return
	}
	s.ingested.Add(uint64(len(lot)))
	var preuves []evidence.Record
	for _, e := range lot {
		if r, ok := s.preuve(e); ok {
			preuves = append(preuves, r)
		}
	}
	if s.ledger != nil && len(preuves) > 0 {
		if _, err := s.ledger.AppendLot(preuves); err != nil {
			log.Printf("actord: evidence (lot de %d, rejoue un par un) : %v", len(preuves), err)
			for _, r := range preuves {
				if _, err := s.ledger.Append(r); err != nil {
					log.Printf("actord: evidence: %v", err)
				}
			}
		}
	}
}

// serveIngest écoute le socket d'ingestion. Chaque connexion apporte des
// enveloppes JSON délimitées par newline (même transport que sentinel.Mirror).
// L'écriture producteur n'est JAMAIS bloquée : si la file est pleine on DÉPOSE
// l'événement et on l' compte (backpressure) — le hot path prime (§11, §15).
func (s *Server) serveIngest(path string, ch chan<- *envelope.Envelope) error {
	_ = os.Remove(path) // socket périmé d'un run précédent
	ln, err := net.Listen("unix", path)
	if err != nil {
		return err
	}
	_ = os.Chmod(path, 0o660)
	log.Printf("actord: ingestion sur %s (shadow=%v)", path, s.shadow)
	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			log.Printf("actord: accept: %v", err)
			continue
		}
		go s.handleConn(conn, ch)
	}
}

func (s *Server) handleConn(conn net.Conn, ch chan<- *envelope.Envelope) {
	defer conn.Close()
	sc := bufio.NewScanner(conn)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20) // ligne max 1 Mio (anti-forge)
	first := true
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		// SONDE DE SANTÉ ÉGARÉE : un prober HTTP interroge parfois ce socket
		// d'INGESTION (protocole RAW newline-JSON), le confondant avec l'API. Sans
		// ce garde-fou, chaque requête (« GET /health HTTP/1.1 », « Host: … »…)
		// comptait comme autant d'enveloppes « invalides » et polluait la métrique
		// anti-forge. On répond un 200 minimal et on ferme, SANS rien compter — le
		// vrai socket API (actor.sock) reste la bonne cible pour /health.
		if first {
			first = false
			if isHTTPRequestLine(line) {
				_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 3\r\nConnection: close\r\n\r\nok\n"))
				return
			}
		}
		e := new(envelope.Envelope)
		if uerr := json.Unmarshal(line, e); uerr != nil {
			s.invalid.Add(1)
			s.logReject("json", uerr, line)
			continue
		}
		if e.EventID == "" {
			e.EventID = envelope.NewEventID()
		}
		if err := e.Validate(); err != nil {
			s.invalid.Add(1)
			s.logReject("validate", err, line)
			continue
		}
		select {
		case ch <- e:
		default:
			s.dropped.Add(1) // file pleine : on dépose plutôt que bloquer le producteur
		}
	}
}

// isHTTPRequestLine reconnaît une ligne de requête HTTP (« GET /x HTTP/1.1 »).
// Strict : commence par une méthode connue ET contient " HTTP/". Une enveloppe
// JSON commence par '{' → jamais confondue, même si un champ contient " HTTP/".
func isHTTPRequestLine(line []byte) bool {
	if !bytes.Contains(line, []byte(" HTTP/")) {
		return false
	}
	for _, m := range [][]byte{
		[]byte("GET "), []byte("POST "), []byte("HEAD "), []byte("PUT "),
		[]byte("OPTIONS "), []byte("DELETE "), []byte("PATCH "),
	} {
		if bytes.HasPrefix(line, m) {
			return true
		}
	}
	return false
}

// logReject journalise, de façon ÉCHANTILLONNÉE, la raison du rejet d'une
// enveloppe (JSON malformé ou Validate). Précieux pour distinguer un capteur mal
// configuré (tout rejeté) d'un vrai flux forgé. On journalise les 30 premiers
// puis un sur 200, avec un extrait borné de la ligne (jamais toute une charge).
func (s *Server) logReject(kind string, err error, line []byte) {
	n := s.invalid.Load()
	if n > 30 && n%200 != 0 {
		return
	}
	snip := line
	if len(snip) > 300 {
		snip = snip[:300]
	}
	log.Printf("actord: enveloppe rejetée (%s) #%d: %v | %s", kind, n, err, snip)
}

// serveAPI expose l'API read-only locale (RFC-0013 §9) sur un socket unix, que
// le vhost du Hall proxie. Aucune route n'écrit ni ne décide.
func (s *Server) serveAPI(path string) error {
	_ = os.Remove(path)
	ln, err := net.Listen("unix", path)
	if err != nil {
		return err
	}
	_ = os.Chmod(path, 0o660)
	log.Printf("actord: API sur %s", path)
	srv := &http.Server{Handler: s.apiMux(), ReadHeaderTimeout: 5 * time.Second}
	return srv.Serve(ln)
}

// apiMux construit le routage de l'API, séparé de l'écoute pour que les tests
// passent par les mêmes routes que le socket.
func (s *Server) apiMux() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, map[string]any{"ok": true, "schema": envelope.SchemaVersion})
	})
	// Routes exposées à DEUX préfixes : le préfixe complet (relais nginx du Hall,
	// chemin préservé) ET la racine (agrégateur admin.gk2, qui STRIPPE le préfixe
	// /api/v1/<module> ; vhost actor.gk2). Le même socket sert ainsi le Hall ET
	// le panneau admin.
	//
	// VUE RÉDUITE PAR DÉFAUT (#1608, voir vue.go). L'arbre préfixé ne sert que
	// la projection sans cibles ; la racine ne sert la vue complète qu'avec
	// `X-Sbx-Vue: complete`. Dans la vue réduite, /evidence et /feedback
	// n'existent pas.
	for _, arbre := range []struct {
		p      string
		relais bool
	}{{"/api/v1/actor", true}, {"", false}} {
		p := arbre.p
		route := func(h http.HandlerFunc) http.HandlerFunc {
			if arbre.relais {
				return arbreRelais(h)
			}
			return h
		}
		mux.HandleFunc("GET "+p+"/stats", route(s.handleStats))
		mux.HandleFunc("GET "+p+"/actors", route(s.handleActors))
		mux.HandleFunc("GET "+p+"/actors/{id}", route(s.handleActor))
		mux.HandleFunc("GET "+p+"/activite", route(s.handleActivite)) // #3936 : compteurs horaires de 60 acteurs au plus, sans adresse ni cible
		mux.HandleFunc("GET "+p+"/campaigns", route(s.handleCampaigns))
		mux.HandleFunc("GET "+p+"/robots", route(s.handleRobots))                          // compteurs par famille : jamais d'adresse (#2201)
		mux.HandleFunc("GET "+p+"/mesures", route(s.handleMesures))                        // compteurs par cran ; adresses seulement en vue complète (#2274)
		mux.HandleFunc("GET "+p+"/radar", route(s.handleRadar))                            // synthèse sans adresse ni cible : servie aussi dans la vue réduite (phase 5)
		mux.HandleFunc("GET "+p+"/overview", route(s.handleApercu))                        // compteurs seulement : servi aussi dans la vue réduite
		mux.HandleFunc("GET "+p+"/proposals", route(horsVueReduite(s.handlePropositions))) // adresses : jamais dans la vue réduite
		mux.HandleFunc("GET "+p+"/evidence/{id}", route(horsVueReduite(s.handleEvidence)))
		// Phase 3 (#2240) : chronologie, graphe, risque/confiance/scénario/décision d'un acteur, et événements. Adresses et cibles : vue complète seulement.
		mux.HandleFunc("GET "+p+"/actors/{id}/timeline", route(horsVueReduite(s.handleActorTimeline)))
		mux.HandleFunc("GET "+p+"/actors/{id}/graph", route(horsVueReduite(s.handleActorGraph)))
		mux.HandleFunc("GET "+p+"/actors/{id}/risk", route(horsVueReduite(s.handleActorRisk)))
		mux.HandleFunc("GET "+p+"/events", route(horsVueReduite(s.handleEvents)))
		mux.HandleFunc("POST "+p+"/feedback/{id}", route(horsVueReduite(s.handleFeedback)))
	}
	return mux
}

// statsTTL : relire et décoder 24 h d'événements coûte cher sur une box chargée ; jamais sur le chemin d'une requête.
const statsTTL = 60 * time.Second // #3320 : etait 30 s

// statsCache rend le dernier instantané des stats (double tampon, voir tampon.go).
func (s *Server) statsCache() (store.Stats, error) {
	return s.statsT.lire(statsTTL, func() (store.Stats, error) { return s.store.Stats(time.Now().Unix()) })
}

func (s *Server) handleStats(w http.ResponseWriter, _ *http.Request) {
	st, err := s.statsCache()
	if err != nil {
		http.Error(w, "stats indisponibles", http.StatusInternalServerError)
		return
	}
	// Agrégats de corrélation (acteurs, campagnes, posture) depuis le graphe.
	s.mu.Lock()
	actors := s.graph.Len()
	campaigns, top := 0, 0
	for _, a := range s.graph.Actors() {
		if len(a.IPs) >= 2 || len(a.Countries) >= 2 {
			campaigns++
		}
		if a.Priority > top {
			top = a.Priority
		}
	}
	s.mu.Unlock()

	// Posture globale : 100 quand rien ne pèse, dégradée par l'acteur le plus
	// prioritaire (dérivée du réel, pas une valeur fixe).
	global := 100 - top/3

	// Contrat consommé par docs/design/actor-intelligence-webui.html.
	writeJSON(w, map[string]any{
		"mode":         "observe",
		"shadow":       s.shadow,
		"posture":      "Protégée",
		"blocked_24h":  st.Blocked24h,
		"attempts_24h": st.Attempts24h,
		"events_24h":   st.Events24h,
		"actors":       actors,
		"campaigns":    campaigns,
		"honey_active": 0, // framework honey-identities : déclaratif, pas encore de leurres actifs
		"honey_hit":    0,
		"global":       global,
		"by_sensor":    st.BySensor,
		"total_events": st.Total,
		"ingested":     s.ingested.Load(),
		"dropped":      s.dropped.Load(),
		"invalid":      s.invalid.Load(),
	})
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}
