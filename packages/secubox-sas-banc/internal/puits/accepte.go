// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

package puits

import (
	"bytes"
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

// Acceptant (port 19999) : tout flux TCP/UDP qui n'est ni DNS ni téléchargement. Accepté, compté, journalisé ;
// JAMAIS relayé : aucun chemin de ce fichier n'appelle composer/ComposerUDP.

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

// traiterC2 : corps commun des écouteurs 19999 (acceptant) et 19998 (canal C2, canal.go). Le RELAIS par Tor n'existe
// QUE sur le canal (canal=true) : le 19999 ne le prend jamais, même réglé (#4650).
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
	// #4675 : relais TRANSPARENT — relaie la connexion que le robot établit RÉELLEMENT (toute destination publique),
	// dès le 1er passage, mais seulement après l'avoir acceptée localement ET vu des octets du robot ; Tor n'est JAMAIS
	// composé avant (un balayage / une connexion muette n'atteint jamais Tor). Un seul C2 par passage (TransparentMax).
	// Seul mode relayé AUSSI sur l'acceptant 19999 (le seul écouteur câblé sur le banc) ; fixe/passage restent CANAL.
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
		n, issue = p.relayerTor(c, flux, sortie, conv, ap, reg.Relais)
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

// relaisTransparent (#4675) : accepte la connexion LOCALEMENT, LIT le premier envoi du robot, et ne compose Tor que si
// le robot émet réellement des octets (« vivant » = au moins un octet du robot dans la fenêtre acceptantDelai). Rien
// émis (balayage, connexion muette, server-first) : JAMAIS de Tor, aucun créneau consommé, aucun audit de relais —
// seulement une ligne de trace « balayage ». Octets présents : réserve l'unique créneau (TransparentMax = un seul C2
// par passage), compose Tor vers la destination d'origine du robot et relaie les deux sens (enregistrés comme les
// autres modes, via relayerTor) ; échec Tor : simulateur, jamais en clair. Rend (octets reçus du robot, verdict, raison).
func (p *Puits) relaisTransparent(c net.Conn, flux io.Reader, w io.Writer, conv *conversation, dest netip.AddrPort,
	reg ReglageC2, id string) (int64, string, string) {
	// 1. Premier envoi du robot, borné. Lu sur la connexion DÉJÀ acceptée localement : Tor n'est pas encore touché.
	c.SetReadDeadline(time.Now().Add(acceptantDelai))
	buf := make([]byte, 4096)
	k, _ := flux.Read(buf)
	if k == 0 {
		p.journalPuits("puits : relais transparent (passage %s, %s:%d) : aucun octet du robot, balayage, pas de Tor",
			id, assainir(dest.Addr().String()), dest.Port())
		return 0, "puits", "c2_transparent_balayage_"
	}
	// Le premier envoi est replacé en tête du flux : relayerTor (robot → C2) l'enverra au C2 et l'enregistrera.
	fluxT := io.MultiReader(bytes.NewReader(append([]byte(nil), buf[:k]...)), flux)
	// 2. Échange vivant : réserve l'unique créneau. Au-delà, un autre C2 est déjà relayé pour ce passage : simulateur.
	if !p.prendreTransparent(id) {
		p.journalPuits("puits : relais transparent (passage %s) : un C2 est déjà relayé (TransparentMax), simulateur", id)
		n := simuler(c, fluxT, w, conv, reg.Reponse)
		return n, "puits", "c2_transparent_quota_"
	}
	// 3. Compose Tor SEULEMENT maintenant (robot vivant, destination publique déjà vérifiée par transparentPermis).
	conv.e.Mode, conv.e.Reponse = "relais_tor", ""
	n, issue := p.relayerTor(c, fluxT, w, conv, dest, reg.Relais)
	conv.e.Relais = issue
	if issue == "ok" {
		return n, "relaye", "c2_tor_transparent_"
	}
	// Tor indisponible/refus : repli simulateur (jamais en clair), le premier envoi est rejoué depuis fluxT.
	conv.e.Mode, conv.e.Reponse = "simulateur", reg.Reponse
	c.SetDeadline(time.Now().Add(acceptantDelai))
	conv.echeance = time.Time{}
	n = simuler(c, fluxT, w, conv, reg.Reponse)
	return n, "puits", "c2_" + issue + "_"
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
		var n int
		var err error
		var src *net.UDPAddr
		var srcAddr net.Addr
		dest := "inconnu"
		if uc != nil {
			var on int
			n, on, _, src, err = uc.ReadMsgUDP(buf, oob)
			if err == nil {
				if a, ok := p.OrigUDP(oob[:on]); ok {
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
		id := p.Passage()
		l := Ligne{Proto: "udp", Dest: dest, Octets: int64(n), Verdict: "puits"}
		if k, ok := decoderKRPC(buf[:n]); ok {
			reg := p.reglageC2()
			if reg.Adaptateurs == nil || *reg.Adaptateurs {
				l.Krpc, l.Noeud, l.InfoHash, l.Raison = k.Type, k.Noeud, k.InfoHash, "dht_"+k.Type
				// V4 (#4663) : armé, le puits RÉPOND en ne désignant QUE le pont (10.101.0.0/24), au seul émetteur
				// (sur le pont) ; jamais une sortie réelle, jamais un pair public. Sinon : observation seule.
				if reg.V4 {
					if rep := reponseKRPC(k); rep != nil && p.repondreUDP(pc, uc, src, srcAddr, rep) {
						l.Raison = "dht_" + k.Type + "_pont"
					}
				}
				// Signalement (#4663) : un announce_peer = un nouveau pair/C2 annoncé par le robot (activation).
				if k.Type == "q_announce_peer" {
					p.signaler(id, SignalPair, k.InfoHash)
				}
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
