// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

package puits

import (
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Acceptant (port 19999) : tout flux TCP/UDP qui n'est ni DNS ni téléchargement. Accepté, compté, journalisé ; JAMAIS
// de sortie DIRECTE : aucun chemin de ce fichier n'appelle composer/ComposerUDP. Seul le relais TRANSPARENT armé
// (#4675) sort depuis ici, et uniquement par Tor (ComposerTor, SOCKS 127.0.0.1) ; voir traiterC2.

const (
	acceptantMax = 1 << 20
	// C2OctetsMax / C2FichiersMax : début de chaque flux sortant vers un tiers (le plus souvent le poste de commande
	// du botnet : enregistrement, poignée de main, identifiant du bot) gardé dans passages/<id>/c2/ (#4574). Au-delà de
	// C2FichiersMax, plus aucun fichier, mais chaque flux reste compté et regroupé (groupes.go, c2_groupes.json).
	C2OctetsMax   = 4096
	C2FichiersMax = 200
)

// acceptantDelai : variable pour les tests seulement.
var acceptantDelai = 20 * time.Second

// journalPuits : une ligne de diagnostic (journal du service) ; remplaçable par Puits.Log (tests).
func (p *Puits) journalPuits(format string, a ...any) {
	if p.Log != nil {
		p.Log(format, a...)
		return
	}
	log.Printf(format, a...)
}

// enregistrerC2 : fichier c2/<n>-<ip>_<port>.bin du passage (n borné par C2FichiersMax), ou nil.
func (p *Puits) enregistrerC2(id, dest string, port int) (*os.File, string) {
	if id == HorsPassage {
		p.journalPuits("puits : capture C2 refusée vers %s:%d (aucun passage en cours)", assainir(dest), port)
		return nil, ""
	}
	e := p.etat(id)
	p.mu.Lock()
	if e.c2 >= C2FichiersMax {
		p.mu.Unlock()
		p.journalPuits("puits : capture C2 refusée vers %s:%d (passage %s : %d emplacements épuisés)", assainir(dest), port, id, C2FichiersMax)
		return nil, ""
	}
	e.c2++
	n := e.c2
	p.mu.Unlock()
	d := filepath.Join(p.dossier(id), "c2")
	if os.MkdirAll(d, 0o750) != nil {
		return nil, ""
	}
	nom := fmt.Sprintf("c2/%03d-%s_%d.bin", n, strings.NewReplacer(":", "_", "/", "_").Replace(assainir(dest)), port)
	f, err := os.OpenFile(filepath.Join(p.dossier(id), nom), os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o640)
	if err != nil {
		return nil, ""
	}
	return f, nom
}

// borneEcriture : écrit au plus n octets dans w, absorbe le reste (io.Copy continue de compter).
type borneEcriture struct {
	w io.Writer
	n int64
}

func (b *borneEcriture) Write(x []byte) (int, error) {
	if b.n > 0 {
		k := min(int64(len(x)), b.n)
		b.w.Write(x[:k])
		b.n -= k
	}
	return len(x), nil
}

// tampon : garde les n premiers octets, absorbe le reste.
type tampon struct {
	b []byte
	n int
}

func (t *tampon) Write(x []byte) (int, error) {
	if r := t.n - len(t.b); r > 0 {
		t.b = append(t.b, x[:min(r, len(x))]...)
	}
	return len(x), nil
}

func (p *Puits) servirAutreTCP(ln net.Listener) {
	p.accepter(ln, func(c net.Conn) {
		dest, port := "inconnu", 0
		if ap, err := p.OrigDst(c); err == nil {
			// Connexion de données FTP passive (redirigée ici par nft) : remise à la session qui l'attend.
			if a := p.prendrePASV(adresseDe(c.RemoteAddr()), int(ap.Port())); a != nil {
				a.conn <- c // tampon de 1, une seule remise par attente
				select {
				case <-a.fini: // la session a fini avec la connexion
				case <-time.After(3 * time.Minute):
				}
				return
			}
			dest, port = ap.Addr().String(), int(ap.Port())
		}
		flux, get := trier(c)
		if get && p.remettreHTTP(c, flux) {
			return
		}
		p.traiterC2(c, flux, dest, port, false)
	})
}

// traiterC2 : corps commun des écouteurs 19999 (acceptant) et 19998 (canal C2, canal.go). Sur le 19999, le relais Tor
// n'existe QUE pour le mode TRANSPARENT armé (r.Actif && Mode == transparent) ; les modes fixe et passage restent
// canal-only (canal=true). Frontière #4650 assouplie au seul transparent armé — voir l'exception RULES-CODE §10 #4675.
func (p *Puits) traiterC2(c net.Conn, flux io.Reader, dest string, port int, canal bool) {
	c.SetDeadline(time.Now().Add(acceptantDelai))
	id := p.Passage()
	f, nom := p.enregistrerC2(id, dest, port)
	// Début de l'échange toujours gardé en mémoire (signature du groupe), même au-delà de C2FichiersMax.
	tete := &tampon{n: SignatureOctets}
	var sortie io.Writer = tete
	if f != nil {
		sortie = io.MultiWriter(tete, &borneEcriture{w: f, n: C2OctetsMax})
	}
	debut := time.Now()
	// #4634 : simulateur de C2 (réponse minimale du réglage du passage), conversation enregistrée dans les deux sens.
	reg := p.reglageC2()
	var scenarioC2 *scenario
	if reg.Reponse == ReponseScript { // scénario illisible, lien, hors -etat… : « rien », jamais d'invention
		if scenarioC2 = p.chargerScenario(reg.Script); scenarioC2 == nil {
			reg.Reponse = ReponseRien
		}
	}
	conv := nouvelleConversation(port, "simulateur", reg.Reponse)
	conv.script = scenarioC2
	conv.journal = p.journalPuits
	var txt *os.File
	tenu := canal && p.canalTenu(reg, id) // mode 3 : connexion tenue CanalTenuMax, injection émulée relevée
	echeanceLecture := time.Now().Add(acceptantDelai)
	if tenu {
		conv.echeance = debut.Add(CanalTenuMax)
		echeanceLecture = conv.echeance
		c.SetDeadline(conv.echeance)
	}
	if canal {
		conv.e.Canal = CanalClair
		if f != nil {
			txt = conv.ouvrirCanal(p.dossier(id), nom)
		}
		flux = conv.detecterTLS(c, flux, echeanceLecture)
	}
	var n int64
	verdict, raison := "puits", "c2_"
	var ap netip.AddrPort
	apOk := false
	if v, err := netip.ParseAddrPort(fmt.Sprintf("%s:%d", dest, port)); err == nil {
		ap, apOk = v, true
	}
	// #4675 : relais TRANSPARENT — RELAIS PUR de bout en bout vers le VRAI C2, dès que le robot établit une connexion
	// vers une destination publique (1er passage, sans C2 connu d'avance). Seul mode relayé AUSSI sur l'acceptant 19999
	// (le seul écouteur câblé sur le banc) ; fixe/passage restent CANAL (#4650).
	transparent := apOk && p.transparentPermis(id, ap, reg.Relais)
	// #4634 niveau 2 : la connexion vers le C2 réglé part par Tor (deux sens, enregistrée) ; échec : simulateur,
	// jamais de repli en clair. Fixe/passage : CANAL seulement (le 19999 ne relaie jamais, #4650).
	relaie := false
	if canal && !transparent {
		relaie = apOk && p.prendreRelaisTor(id, ap, reg.Relais)
	}
	// #4650 mode 3 : C2 émulé, seulement sur un canal tenu (canal_tenu + autorisation root), jamais pendant un relais.
	// Arrêtée avant l'écriture de l'échange : aucun segment ⬇️ ne lui échappe.
	arreterEmule := func() {}
	if tenu && !relaie && !transparent && id != HorsPassage {
		fin := make(chan struct{})
		fini := make(chan struct{})
		go func() { defer close(fini); p.injecterEmule(c, conv, id, fin) }()
		arreterEmule = func() { close(fin); <-fini }
	}
	switch {
	case relaie:
		var issue string
		conv.e.Mode, conv.e.Reponse = "relais_tor", ""
		n, issue = p.relayerTor(c, flux, sortie, conv, ap, reg.Relais, "") // fixe/passage : sans isolation (inchangé)
		conv.e.Relais = issue
		if issue == "ok" {
			verdict, raison = "relaye", "c2_tor_"
		} else {
			conv.e.Mode, conv.e.Reponse = "simulateur", reg.Reponse
			raison = "c2_" + issue + "_"
			c.SetDeadline(time.Now().Add(acceptantDelai)) // l'essai de Tor a pu consommer l'échéance
			conv.echeance = time.Time{}                   // relais tenté : jamais de canal tenu
			n = simuler(c, flux, sortie, conv, reg.Reponse)
		}
	case transparent && p.dotIntercepte(id, ap):
		// #4666 : DNS chiffré (DoT) répondu par le banc, le nom du C2 devient visible (dns_dot.go).
		conv.e.Mode, conv.e.Reponse = "dot_intercepte", ""
		n, verdict, raison = p.servirDoT(c, flux, sortie, id, ap)
	case transparent:
		n, verdict, raison = p.relaisTransparent(c, flux, sortie, conv, ap, reg, id)
	default:
		n = simuler(c, flux, sortie, conv, reg.Reponse)
	}
	arreterEmule()
	p.noterC2(id, "tcp", dest, port, n, tete.b)
	echange := ""
	if txt != nil {
		conv.fermerCanal()
		if n == 0 {
			os.Remove(txt.Name())
		}
	}
	if f != nil {
		f.Close()
		if n == 0 {
			os.Remove(filepath.Join(p.dossier(id), nom))
		} else {
			echange = conv.ecrire(p.dossier(id), nom)
		}
		if n == 0 {
			nom = ""
		}
	}
	p.JournaliserLigne(id, Ligne{Proto: "tcp", Dest: dest, Port: port, Octets: n, Envoyes: conv.e.Envoyes,
		Verdict: verdict, Raison: raison + strconv.Itoa(int(time.Since(debut).Seconds())) + "s", Fichier: nom,
		Echange: echange})
}

// relaisTransparent (#4675) : RELAIS PUR de bout en bout vers le VRAI C2. La connexion du robot vers une destination
// publique est DÉJÀ établie (transparentPermis vrai) ; on ouvre Tor vers CETTE destination, dans un circuit Tor ISOLÉ
// par C2 (isolationTor), et on splice les deux sens via relayerTor, SANS lire d'abord, SANS jouer le serveur, SANS rien
// fabriquer : le robot parle au vrai C2, dont le hello (server-first) revient naturellement. Le puits n'est au milieu
// que pour TOUT enregistrer. Un échantillon peut contacter plusieurs C2 : chacun est relayé isolé et enregistré à part.
//
// Deux plafonds DURS par passage : tentatives Tor (TransparentTentativesMax, borne l'amplification même sous balayage)
// et C2 DISTINCTS retenus (TransparentC2Max). Garde anti-balayage : une destination n'est RETENUE (auditée, comptée au
// budget C2) que si elle tient un vrai dialogue BIDIRECTIONNEL (octets dans les deux sens) ; un contact qui n'échange
// pas (scan) n'est jamais retenu ni audité. Tor ne joint pas la destination (C2 mort, port fermé, Tor absent) : rien
// relayé, pas de tentative perdue en audit, repli de CONNECTIVITÉ seulement — simulateur en mode « rien » (ReponseRien) :
// on lit/enregistre ce que le robot a envoyé mais on ne répond JAMAIS à la place du C2. Rend (octets reçus, verdict, raison).
func (p *Puits) relaisTransparent(c net.Conn, flux io.Reader, w io.Writer, conv *conversation, dest netip.AddrPort,
	reg ReglageC2, id string) (int64, string, string) {
	// Budget de C2 distincts : un C2 NOUVEAU au-delà du plafond est contenu AVANT tout Tor (jamais relayé, pas d'audit) ;
	// une reconnexion d'un C2 déjà retenu passe. Garde anti-balayage côté plafond : une fois le budget plein, aucune
	// destination nouvelle (donc aucun balayage) n'ouvre plus de circuit.
	if !p.placeTransparent(id, dest) {
		p.journalPuits("puits : relais transparent (passage %s) : plafond de C2 distincts atteint, contact contenu", id)
		return p.contenirTransparent(c, flux, w, conv), "puits", "c2_transparent_plafond_c2_"
	}
	// Garde anti-balayage AVANT Tor (#4666) : une destination n'ouvre un circuit qu'une fois RETENTÉE (un C2 se
	// reconnecte, une cible de balayage non). Premier contact contenu, sans réponse fabriquée, sans tentative consommée.
	if ok, plein := p.retenteTransparent(id, dest); !ok {
		if plein {
			return p.contenirTransparent(c, flux, w, conv), "puits", "c2_transparent_vus_plein_"
		}
		return p.contenirTransparent(c, flux, w, conv), "puits", "c2_transparent_premier_contact_"
	}
	// Plafond d'amplification : au-delà, le contact est contenu, jamais relayé, sans réponse fabriquée.
	if !p.tenterTransparent(id) {
		p.journalPuits("puits : relais transparent (passage %s) : plafond de tentatives Tor atteint, contact contenu", id)
		return p.contenirTransparent(c, flux, w, conv), "puits", "c2_transparent_plafond_tentatives_"
	}
	// Pass-through pur : Tor ouvert vers la destination du robot, circuit isolé, deux sens spliceés et enregistrés.
	conv.e.Mode, conv.e.Reponse = "relais_tor", ""
	n, issue := p.relayerTor(c, flux, w, conv, dest, reg.Relais, isolationTor(dest))
	conv.e.Relais = issue
	if issue != "ok" {
		// Échec de connectivité (relayerTor a échoué AVANT de lire flux : premier envoi intact). Repli de connectivité
		// seulement, JAMAIS d'émulation de C2 : on contient en mode « rien » (aucune réponse fabriquée). Pas d'audit.
		return p.contenirTransparent(c, flux, w, conv), "puits", "c2_" + issue + "_"
	}
	// Garde anti-balayage : on ne RETIENT (audit + budget C2) qu'un vrai dialogue bidirectionnel.
	conv.mu.Lock()
	bidi := conv.e.Recus > 0 && conv.e.Envoyes > 0
	conv.mu.Unlock()
	if !bidi {
		p.journalPuits("puits : relais transparent (passage %s) : contact sans dialogue bidirectionnel, non retenu", id)
		return n, "puits", "c2_transparent_contact_"
	}
	if !p.retenirTransparent(id, dest) {
		p.journalPuits("puits : relais transparent (passage %s) : plafond de C2 distincts atteint, non retenu", id)
		return n, "puits", "c2_transparent_plafond_c2_"
	}
	return n, "relaye", "c2_tor_transparent_"
}

// contenirTransparent (#4675) : repli de CONNECTIVITÉ du mode transparent (Tor injoignable ou plafonds atteints). Le
// puits ne joue JAMAIS le C2 : mode « rien » (ReponseRien) — il lit et enregistre ce que le robot envoie, sans jamais
// fabriquer de réponse ni tenter de « comprendre ». Confinement pur. Rend les octets reçus du robot.
func (p *Puits) contenirTransparent(c net.Conn, flux io.Reader, w io.Writer, conv *conversation) int64 {
	conv.e.Mode, conv.e.Reponse = "simulateur", ReponseRien
	c.SetDeadline(time.Now().Add(acceptantDelai))
	conv.echeance = time.Time{}
	return simuler(c, flux, w, conv, ReponseRien)
}

// servirAutreUDP : la destination d'origine d'un datagramme redirigé n'est pas rendue par getsockopt en UDP ; comme
// en TFTP, nft la copie dans la marque du paquet (chaîne marque_udp) et SO_RCVMARK la remet (origdst_linux.go). Le
// PORT d'origine reste perdu (port = 0) ; sans marque, dest = « inconnu ». SBX C2 Catcher (#4661, V2) : un message
// DHT (KRPC, Mozi) est décodé de façon bornée et journalisé (type, nœud, info_hash) ; AUCUNE réponse n'est envoyée.
func (p *Puits) servirAutreUDP(pc net.PacketConn) {
	buf := make([]byte, 65535)
	oob := make([]byte, 64)
	uc, _ := pc.(*net.UDPConn)
	for {
		var n, oobLen int
		var err error
		var src *net.UDPAddr
		var srcAddr net.Addr
		dest := "inconnu"
		if uc != nil {
			n, oobLen, _, src, err = uc.ReadMsgUDP(buf, oob)
			if err == nil {
				if a, ok := p.OrigUDP(oob[:oobLen]); ok {
					dest = a.String()
				}
			}
		} else {
			n, srcAddr, err = pc.ReadFrom(buf)
		}
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		// Destination d'origine COMPLÈTE (IP:port) par TPROXY (#4666) : sert l'adhésion (V5) et, sous TPROXY, la source
		// des réponses (DNAT/conntrack n'inverse plus la source). À défaut de marque, elle renseigne aussi le journal.
		origine, origOK := p.origineAdhesion(oob[:oobLen])
		if origOK && dest == "inconnu" {
			dest = origine.String()
		}
		id := p.Passage()
		l := Ligne{Proto: "udp", Dest: dest, Octets: int64(n), Verdict: "puits"}
		if k, ok := decoderKRPC(buf[:n]); ok {
			reg := p.reglageC2()
			if reg.Adaptateurs == nil || *reg.Adaptateurs {
				l.Krpc, l.Noeud, l.InfoHash, l.Raison = k.Type, k.Noeud, k.InfoHash, "dht_"+k.Type
				// V5 (#4666, Partie B) : ADHÉSION RÉELLE — relaie en UDP direct les requêtes de LECTURE (ping/find_node/
				// get_peers) vers le VRAI nœud visé (IP:port d'origine, TPROXY), et rend la réponse réelle au clone.
				// announce_peer n'est JAMAIS relayé (pas de republication). Prime sur V4 (vraie DHT au lieu du pont).
				switch {
				case reg.V5 && adhesionRelayable(k.Type) && origOK:
					if rep := p.relayerDHT(id, origine, buf[:n]); rep != nil &&
						p.repondreSource(pc, uc, src, srcAddr, origine, rep) {
						l.Raison, l.Verdict = "dht_"+k.Type+"_adhesion", "relaye"
						l.Dest = masquerAddrPort(origine)
						p.signaler(id, SignalPair, "adhesion")
					}
				case reg.V4:
					// V4 (#4663) : armé, le puits RÉPOND en ne désignant QUE le pont (10.101.0.0/24), au seul émetteur ;
					// jamais une sortie réelle, jamais un pair public. Sous TPROXY, la source de la réponse doit être le
					// nœud visé (repondreSource) pour que le robot l'accepte. Sinon : observation seule.
					if rep := reponseKRPC(k); rep != nil && p.repondreSource(pc, uc, src, srcAddr, origine, rep) {
						l.Raison = "dht_" + k.Type + "_pont"
					}
				}
				// Signalement (#4663) : un announce_peer = un nouveau pair/C2 annoncé par le robot (activation).
				if k.Type == "q_announce_peer" {
					p.signaler(id, SignalPair, k.InfoHash)
				}
			}
		}
		// Ordre DHT Mozi (#4666) : le tasking réel (DDoS, mise à jour) voyage dans la config étiquetée, pas dans
		// l'enveloppe KRPC. On la DÉCODE et JOURNALISE seulement — jamais exécutée, jamais relayée.
		if cfg, ok := decoderConfigMozi(buf[:n]); ok {
			l.Ordre, l.OrdreAtk, l.OrdreSig = cfg.Sections, cfg.AOrdre, cfg.Signature
			if l.Raison == "" {
				l.Raison = "ordre_dht"
			}
		}
		p.JournaliserLigne(id, l)
	}
}

// repondreUDP : renvoie la réponse V4 au seul émetteur, sur la socket d'écoute (jamais Composer : reste sur le pont).
func (p *Puits) repondreUDP(pc net.PacketConn, uc *net.UDPConn, src *net.UDPAddr, srcAddr net.Addr, rep []byte) bool {
	switch {
	case uc != nil && src != nil:
		_, err := uc.WriteToUDP(rep, src)
		return err == nil
	case srcAddr != nil:
		_, err := pc.WriteTo(rep, srcAddr)
		return err == nil
	}
	return false
}
