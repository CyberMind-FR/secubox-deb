// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

package puits

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Simulateur de C2 (#4634, niveau 1) : toute connexion TCP du clone vers une destination non servie (acceptant 19999)
// reçoit une réponse minimale configurable et la conversation est enregistrée, bornée, horodatée, dans les deux sens :
// passages/<id>/c2/<n>-<ip>_<port>.echange.json, à côté du .bin (octets reçus, inchangé). Aucun contact réel.

const (
	FichierReglageC2 = "c2.json" // <Run>/c2.json, écrit par l'orchestrateur au début d'un passage ([c2] de sas-banc.toml)
	FormatEchange    = "secubox-sas-banc/c2-echange/1"
	SegmentsMax      = 64  // segments gardés par conversation (le reste est compté)
	SegmentOctetsMax = 512 // octets gardés par segment
	ReponseRien      = "rien"
	ReponseEcho      = "echo"
	ReponseLigne     = "ligne"
	// VivantMax : taille de la liste blanche de C2 du mode vivant (#4663). Borne dure : un passage n'arme qu'une
	// poignée de C2 identifiés, jamais une liste ouverte.
	VivantMax = 8
	// RelaisPassageMax : C2 au plus dans la liste du relais Tor PAR PASSAGE (#4671, mode « passage » ; = RELAIS_PASSAGE_MAX
	// de l'orchestrateur). Au-delà, les entrées sont ignorées.
	RelaisPassageMax = 4
	// ModeRelaisPassage : [c2.relais_tor] mode = "passage" ; tout autre mode = relais fixe (destination unique).
	ModeRelaisPassage = "passage"
	// ModeRelaisTransparent : [c2.relais_tor] mode = "transparent" (#4675, décision du propriétaire du 11/12) — RELAIS PUR
	// de bout en bout vers le VRAI C2 : dès que le robot établit une connexion vers une destination publique, le puits
	// ouvre Tor vers CETTE destination et splice les deux sens (pass-through), sans C2 connu d'avance, sans jouer le
	// serveur, sans rien fabriquer. Le hello d'un C2 « server-first » revient naturellement. Le puits n'est au milieu que
	// pour TOUT enregistrer (rejeu). Un échantillon peut parler à plusieurs C2 : chacun est relayé dans son propre circuit
	// Tor isolé (isolationTor) et enregistré à part. Tor obligatoire ; échec de connectivité seulement : connexion
	// contenue sans réponse fabriquée (ReponseRien), jamais d'émulation.
	ModeRelaisTransparent = "transparent"
	// TransparentC2Max : C2 DISTINCTS réellement relayés au plus par passage en mode transparent (#4675). Un échantillon
	// peut contacter plusieurs postes de commande ; chacun est relayé isolé et comparé. Borne dure, calée sur VivantMax :
	// un passage n'ouvre jamais une liste ouverte de sorties. Au-delà, un C2 nouveau est contenu (jamais relayé, pas d'audit).
	TransparentC2Max = 8
	// TransparentTentativesMax : tentatives Tor au plus par passage en mode transparent (= 4 × TransparentC2Max). Borne
	// l'amplification MÊME sous balayage : chaque destination contactée consomme une tentative (reconnexions et C2 morts
	// compris) ; au-delà, plus aucun contact n'atteint Tor (contenu, journalisé, pas d'audit). Le facteur 4 laisse de la
	// marge aux reconnexions et à quelques C2 injoignables sans jamais laisser un balayage ouvrir des circuits sans fin.
	TransparentTentativesMax = 32
	// TransparentContactsMin (#4666) : prises de contact d'une même destination avant tout circuit Tor. Constat gk6
	// 13/12 (Mirai 79c838ad) : 21 cibles de balayage vues une seule fois avaient épuisé TransparentTentativesMax avant
	// que le vrai C2, retenté 4 fois, n'atteigne Tor. Les contacts précédents sont contenus (ReponseRien), jamais relayés.
	TransparentContactsMin = 2
	// TransparentVusMax : destinations distinctes comptées au plus par passage (mémoire bornée sous balayage).
	TransparentVusMax = 4096
)

// ReglageC2 : réglage du passage courant ; absent, illisible ou invalide ⇒ « rien », relais coupé.
type ReglageC2 struct {
	Reponse string         `json:"reponse"`
	Script  string         `json:"script,omitempty"` // mode « script » : scénario, chemin RELATIF sous -etat (script.go)
	Relais  *ReglageRelais `json:"relais,omitempty"`
	// CanalTenu (#4650, mode 3) : connexion du canal tenue CanalTenuMax et injection émulée relevée (emule.go),
	// seulement avec une autorisation root du passage courant.
	CanalTenu bool `json:"canal_tenu,omitempty"`
	// Adaptateurs : SBX C2 Catcher (#4661) ; absent = actifs, false = coupés pour le passage.
	Adaptateurs *bool `json:"adaptateurs,omitempty"`
	// SBX Vivarium (#4663) — tout OFF par défaut (absent = inerte, comportement #4661 inchangé).
	// Vivant (V-vivant) : liste blanche de C2 relayés PAR TOR pour ce passage (geste c2-vivant-armer). Le relais
	// vers un DEST de la liste accepte les query strings (protocole du C2) ; un DEST hors liste reste au puits.
	Vivant []string `json:"vivant,omitempty"`
	// V4 : répondre (borné) aux find_node/get_peers de la DHT Mozi en NE désignant QUE 10.101.0.0/24 ; absent =
	// observation seule (#4661 inchangé).
	V4 bool `json:"v4,omitempty"`
	// V5 : ADHÉSION RÉELLE à la DHT (#4666, Partie B) — relaie en UDP direct les ping/find_node/get_peers du clone
	// vers le VRAI nœud visé (IP:port d'origine, TPROXY), et rend la réponse réelle au clone, pour que le décodeur de
	// config lise les VRAIS ordres. OBSERVE + REÇOIT seulement : announce_peer JAMAIS relayé (pas de republication,
	// pas de nœud bot fonctionnel) ; borné (pairs, débit, durée) ; gk6 UNIQUEMENT (le ctl refuse hors banc). Absent =
	// comportement V4/#4661 inchangé.
	V5 bool `json:"v5,omitempty"`
}

// ReglageRelais : niveau 2 (relais par Tor), voir relais_tor.go.
type ReglageRelais struct {
	Actif       bool   `json:"actif"`
	Destination string `json:"destination"` // ip:port du C2 identifié, seule destination relayée
	Socks       string `json:"socks"`       // 127.0.0.1:port du SOCKS de Tor
	DureeMax    int    `json:"duree_max"`   // secondes
	OctetsMax   int64  `json:"octets_max"`  // par sens
	// Connexions : connexions relayées au plus pour ce passage (#4650) : 1 par défaut ; 2 seulement quand l'orchestrateur
	// de DeviceLab autorise LA reconnexion d'après redémarrage (c2.json réécrit après le redémarrage). Hors bornes : 1.
	Connexions int `json:"connexions,omitempty"`
	// Mode (#4671, #4675) : "passage" = les destinations sont les C2 déjà identifiés pour l'échantillon de CE passage
	// (Liste, écrite par l'orchestrateur AVANT le démarrage du clone, figée) et `Destination` est ignorée ;
	// "transparent" (#4675) = aucune destination d'avance, la cible est celle que le robot établit réellement au runtime
	// (relaisTransparent) ; sinon relais fixe (destination unique).
	Mode string `json:"mode,omitempty"`
	// Liste : C2 du passage (mode "passage"), revalidés ici (IPv4 publique, RelaisPassageMax au plus).
	Liste []string `json:"destinations,omitempty"`
	// Destinations : liste blanche de C2 du mode vivant (#4663), remplie par reglageC2 depuis le champ `vivant` ; le
	// relais Tor part aussi vers ces DEST (bornes conservées, relaisMax). Jamais lue directement du JSON du relais.
	Destinations []string `json:"-"`
}

func (p *Puits) reglageC2() ReglageC2 {
	r := ReglageC2{Reponse: ReponseRien}
	b, err := lireBorne(filepath.Join(p.Run, FichierReglageC2), 4096)
	if err != nil {
		return r
	}
	var lu ReglageC2
	if json.Unmarshal(b, &lu) != nil {
		return r
	}
	switch lu.Reponse {
	case ReponseEcho, ReponseLigne:
		r.Reponse = lu.Reponse
	case ReponseScript:
		r.Reponse, r.Script = lu.Reponse, lu.Script
	}
	if lu.Relais != nil && lu.Relais.Actif {
		switch lu.Relais.Mode {
		case ModeRelaisPassage:
			// Mode passage : jamais de destination fixe ; liste vide après validation = aucun relais (simulateur).
			lu.Relais.Destination = ""
			if l := destinationsBornees(lu.Relais.Liste, RelaisPassageMax); l != nil {
				lu.Relais.Destinations = l
				r.Relais = lu.Relais
			}
		case ModeRelaisTransparent:
			// Mode transparent (#4675) : aucune destination d'avance, aucune liste blanche. La cible est celle que le
			// robot établit réellement, décidée au runtime (relaisTransparent) ; seuls comptent socks et bornes.
			lu.Relais.Destination, lu.Relais.Liste, lu.Relais.Destinations = "", nil, nil
			r.Relais = lu.Relais
		default:
			r.Relais = lu.Relais
		}
	}
	r.CanalTenu = lu.CanalTenu
	r.Adaptateurs = lu.Adaptateurs
	r.Vivant = destinationsBornees(lu.Vivant, VivantMax)
	r.V4 = lu.V4
	r.V5 = lu.V5
	// Mode vivant : la liste blanche étend les destinations du relais Tor (le relais doit être actif pour le socks).
	// Jamais en transparent : la cible y est celle du robot, pas une liste (#4675).
	if r.Relais != nil && r.Relais.Mode != ModeRelaisTransparent && len(r.Vivant) > 0 {
		for _, v := range r.Vivant {
			if !slices.Contains(r.Relais.Destinations, v) {
				r.Relais.Destinations = append(r.Relais.Destinations, v)
			}
		}
	}
	return r
}

// destinationsBornees : liste blanche de C2 (mode vivant, ou relais par passage #4671), bornée et validée (ip:port
// IPv4 publique, maxi au plus, sans doublon) ; une entrée invalide est écartée, jamais tronquée. Rend nil si la liste
// est vide après validation.
func destinationsBornees(l []string, maxi int) []string {
	out := make([]string, 0, len(l))
	for _, s := range l {
		if len(out) >= maxi {
			break
		}
		ap, err := netip.ParseAddrPort(s)
		if err != nil || !ap.Addr().Is4() || !Permise(ap.Addr()) {
			continue
		}
		if !slices.Contains(out, ap.String()) {
			out = append(out, ap.String())
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// lireBorne : fichier régulier (jamais un lien) lu sur au plus n octets.
func lireBorne(chemin string, n int64) ([]byte, error) {
	f, err := os.OpenFile(chemin, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() {
		return nil, os.ErrInvalid
	}
	return io.ReadAll(io.LimitReader(f, n))
}

// Segment : un morceau de la conversation (sens « recu » = du clone, « envoye » = vers le clone).
type Segment struct {
	T       int64  `json:"t_ms"` // depuis le début de la connexion
	Sens    string `json:"sens"`
	Octets  int    `json:"octets"`
	Donnees []byte `json:"donnees"` // au plus SegmentOctetsMax (base64 en JSON)
	// Origine d'un ⬇️ (#4650) : seul un ⬇️ venu d'un vrai C2 (relais, script rejoué, émulation) peut être un ordre ;
	// une réponse toute faite du puits (rien/echo/ligne) jamais. Vide pour un ⬆️.
	Origine string `json:"origine,omitempty"`
}

// Origines d'un segment ⬇️. OrigineEmule : commande du C2 émulé (emule.go), seule écrivaine.
const (
	OrigineRelais = "relais"
	OrigineScript = "script"
	OrigineEmule  = "emule"
	OriginePuits  = "puits"
)

// Echange : fichier .echange.json d'une connexion.
type Echange struct {
	Format   string    `json:"format"`
	Debut    string    `json:"debut"`
	DureeMs  int64     `json:"duree_ms"`
	Port     int       `json:"port"`
	Mode     string    `json:"mode"` // simulateur | relais_tor
	Reponse  string    `json:"reponse,omitempty"`
	Recus    int64     `json:"recus"`
	Envoyes  int64     `json:"envoyes"`
	Segments []Segment `json:"segments"`
	Omis     int       `json:"segments_omis,omitempty"`
	Notes    []string  `json:"notes,omitempty"`  // faits du rejeu « script » : divergence, incomplet
	Relais   string    `json:"relais,omitempty"` // issue du relais : ok | refus_<raison>
	Canal    string    `json:"canal,omitempty"`  // canal C2 (19998) : clair | chiffre (entête TLS), vide ailleurs
	// CanalTronque : canal.txt incomplet, et pourquoi : plafond | ecriture (vide = complet).
	CanalTronque string `json:"canal_tronque,omitempty"`
}

type conversation struct {
	mu    sync.Mutex
	debut time.Time
	e     Echange
	txt   *os.File // canal.txt (canal.go) : copie complète (plafonnée, marqueur explicite), ou nil
	// octets enregistrés dans canal.txt par sens ; journal : diagnostic du puits
	txtArret  bool // plafond atteint ou écriture en échec : plus rien n'est écrit
	txtOctets map[string]int64
	journal   func(string, ...any)
	script    *scenario // mode « script » (script.go), nil sinon ; touché par la seule goroutine de simuler
	echeance  time.Time // non nulle : fin de lecture de simuler (canal tenu, mode 3) au lieu de acceptantDelai
}

func nouvelleConversation(port int, mode, reponse string) *conversation {
	d := time.Now()
	return &conversation{debut: d, e: Echange{Format: FormatEchange, Debut: d.UTC().Format(time.RFC3339Nano), Port: port,
		Mode: mode, Reponse: reponse, Segments: []Segment{}}}
}

func (c *conversation) noter(sens string, x []byte) { c.noterOrigine(sens, "", x) }

// noterOrigine : comme noter, avec l'origine d'un ⬇️ (Origine*).
func (c *conversation) noterOrigine(sens, origine string, x []byte) {
	if len(x) == 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if sens == "recu" {
		c.e.Recus += int64(len(x))
	} else {
		c.e.Envoyes += int64(len(x))
	}
	c.ecrireCanal(sens, x) // sous c.mu ; non tronqué, contrairement à l'échange.json
	if len(c.e.Segments) >= SegmentsMax {
		c.e.Omis++
		return
	}
	k := min(len(x), SegmentOctetsMax)
	c.e.Segments = append(c.e.Segments, Segment{T: time.Since(c.debut).Milliseconds(), Sens: sens, Octets: len(x), Origine: origine,
		Donnees: append([]byte(nil), x[:k]...)})
}

// ecrire : c2/<base>.echange.json (création exclusive, jamais un lien suivi) ; nom relatif au passage, ou "".
func (c *conversation) ecrire(dossierPassage, base string) string {
	c.mu.Lock()
	c.e.DureeMs = time.Since(c.debut).Milliseconds()
	b, err := json.Marshal(c.e)
	c.mu.Unlock()
	if err != nil || base == "" {
		return ""
	}
	nom := strings.TrimSuffix(base, ".bin") + ".echange.json"
	f, err := os.OpenFile(filepath.Join(dossierPassage, nom), os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o640)
	if err != nil {
		return ""
	}
	defer f.Close()
	if _, err := f.Write(b); err != nil {
		return ""
	}
	return nom
}

// reponseA : octets renvoyés au clone pour un segment reçu, selon le mode.
func reponseA(mode string, recu []byte) []byte {
	switch mode {
	case ReponseEcho:
		return recu
	case ReponseLigne:
		return []byte("\n")
	}
	return nil
}

// coalesceDelai : octets arrivés à moins de 100 ms l'un de l'autre = un même message (un segment, une réponse) ; le
// tri HTTP (trier) rend aussi les 4 premiers octets à part.
const coalesceDelai = 100 * time.Millisecond

// simuler : lit le flux du clone jusqu'à fin, délai (fixé par l'appelant sur c) ou acceptantMax ; répond selon le
// mode ; tout passe par w (le .bin et la signature) et par la conversation. Rend le nombre d'octets reçus.
func simuler(c net.Conn, flux io.Reader, w io.Writer, conv *conversation, mode string) int64 {
	buf := make([]byte, 4096)
	var n int64
	fin := false
	nrecu := 0
	echeance := time.Now().Add(acceptantDelai)
	if !conv.echeance.IsZero() {
		echeance = conv.echeance
	}
	for !fin && n < acceptantMax {
		lim := min(int64(len(buf)), acceptantMax-n)
		if sc := conv.script; sc != nil { // mode script : lecture bornée par l'échéance du prochain ⬇️ en attente
			if d, ok := sc.echeance(); ok && d.Before(echeance) {
				c.SetReadDeadline(d)
			} else {
				c.SetReadDeadline(echeance)
			}
		}
		k, err := flux.Read(buf[:lim])
		fin = err != nil
		if sc := conv.script; sc != nil && k == 0 && fin {
			if _, att := sc.echeance(); att && time.Now().Before(echeance) {
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					fin = false
					r, _ := sc.auDelai(time.Now())
					if len(r) > 0 {
						m, e := c.Write(r)
						conv.noterOrigine("envoye", OrigineScript, r[:m])
						if e != nil {
							break
						}
					}
					conv.prendreNotes(sc)
					continue
				}
			}
		}
		// Complément du même message : lecture courte, délai bref, puis échéance d'origine rétablie.
		for !fin && k > 0 && int64(k) < lim {
			c.SetReadDeadline(time.Now().Add(coalesceDelai))
			m, e := flux.Read(buf[k:lim])
			c.SetReadDeadline(echeance)
			k += m
			if e != nil {
				if ne, ok := e.(net.Error); !ok || !ne.Timeout() {
					fin = true
				}
				break
			}
		}
		if k > 0 {
			n += int64(k)
			w.Write(buf[:k])
			conv.noter("recu", buf[:k])
			var r []byte
			origine := OriginePuits
			if sc := conv.script; sc != nil {
				origine = OrigineScript
				r = rejouerScript(sc, buf[:k], nrecu)
				nrecu++
				conv.prendreNotes(sc)
			} else {
				r = reponseA(mode, buf[:k])
			}
			if len(r) > 0 {
				m, e := c.Write(r)
				conv.noterOrigine("envoye", origine, r[:m])
				if e != nil {
					break
				}
			}
		}
	}
	if sc := conv.script; sc != nil {
		if len(sc.file) > 0 {
			sc.notes = append(sc.notes, fmt.Sprintf("reponses_en_attente : %d ⬇️ non envoyé(s) à la fermeture", len(sc.file)))
		}
		conv.prendreNotes(sc)
	}
	return n
}

// prendreNotes : verse dans l'échange les faits du rejeu « script » (une seule fois chacun).
func (c *conversation) prendreNotes(sc *scenario) {
	if len(sc.notes) == 0 {
		return
	}
	c.mu.Lock()
	c.e.Notes = append(c.e.Notes, sc.notes...)
	c.mu.Unlock()
	sc.notes = nil
}
