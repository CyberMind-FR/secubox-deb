// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

package puits

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

// Relais vers le vrai C2 PAR TOR SEULEMENT (#4634, niveau 2, arbitrage du propriétaire du 10/12). Désactivé par
// défaut ([c2.relais_tor] de sas-banc.toml, recopié dans <Run>/c2.json). Le dialogue C2 est un aller-retour : la
// connexion robot ↔ C2 identifié est relayée DANS LES DEUX SENS et tout est enregistré, horodaté et orienté
// (c2/….echange.json, mode « relais_tor »), script rejouable plus tard par le simulateur local.
// Garanties :
//   - une seule destination (ip:port réglé), une seule connexion relayée par passage ; tout autre flux (attaques,
//     balayages déclenchés par les ordres) reste au puits, jamais relayé ;
//   - sortie uniquement par le SOCKS de Tor en boucle locale (127.0.0.1) ; Tor absent ou refus : AUCUN repli en clair,
//     la connexion est servie par le simulateur et l'échange le dit (relais = refus_<raison>) ;
//   - bornes : durée (duree_max) et octets par sens (octets_max).

const (
	RelaisDureeMax  = 600
	RelaisOctetsMax = 1 << 20
	torDelai        = 60 * time.Second
)

var (
	ErrSocksNonLocal = errors.New("SOCKS de Tor hors boucle locale")
	ErrSocks         = errors.New("SOCKS de Tor : refus")
	ErrPasTor        = errors.New("le SOCKS local n'est pas celui de Tor")
)

// socksValide : 127.0.0.1:<port> seulement (le reste du réseau est fermé au puits, IPAddressDeny).
func socksValide(s string) (netip.AddrPort, error) {
	ap, err := netip.ParseAddrPort(s)
	if err != nil || ap.Addr() != netip.MustParseAddr("127.0.0.1") || ap.Port() == 0 {
		return netip.AddrPort{}, ErrSocksNonLocal
	}
	return ap, nil
}

// estTor : preuve que le SOCKS est celui de Tor et non un autre mandataire local (ssh -D…) qui sortirait en clair :
// un SocksPort de Tor répond à une requête HTTP par « Tor is not an HTTP Proxy ».
func estTor(ctx context.Context, s netip.AddrPort) (bool, error) {
	var d net.Dialer
	c, err := d.DialContext(ctx, "tcp4", s.String())
	if err != nil {
		return false, err
	}
	defer c.Close()
	// Échéance du contexte (torDelai) : un Tor qui (ré)amorce répond tard (constaté sur gk6 : > 10 s après reload).
	if dl, ok := ctx.Deadline(); ok {
		c.SetDeadline(dl)
	}
	c.Write([]byte("GET / HTTP/1.0\r\n\r\n"))
	var b []byte
	buf := make([]byte, 512)
	for len(b) < 4096 {
		k, err := c.Read(buf)
		b = append(b, buf[:k]...)
		if strings.Contains(string(b), "Tor is not an HTTP Proxy") {
			return true, nil
		}
		if err != nil {
			break
		}
	}
	return false, nil
}

// isolationTor (#4675) : jeton d'isolation de flux Tor pour une destination — stable (même C2 → même jeton → même
// circuit, les reconnexions le réutilisent), distinct pour deux C2 distincts. Donné comme nom SOCKS, il force Tor
// (IsolateSOCKSAuth, actif par défaut) à dédier un circuit par C2 : deux C2 ne partagent jamais un circuit.
func isolationTor(dest netip.AddrPort) string {
	a := dest.Addr().As4()
	return fmt.Sprintf("sbx-%02x%02x%02x%02x-%d", a[0], a[1], a[2], a[3], dest.Port())
}

// composerTor : CONNECT SOCKS5 (adresse IPv4) vers dest par le SOCKS local de Tor. isolation vide : sans
// authentification (modes fixe/passage, inchangés). isolation non vide (#4675) : authentification nom/mot de passe
// (RFC 1929) où le NOM est le jeton d'isolation — Tor met alors chaque couple sur son propre circuit.
func composerTor(ctx context.Context, socks string, dest netip.AddrPort, isolation string) (net.Conn, error) {
	s, err := socksValide(socks)
	if err != nil {
		return nil, err
	}
	if !dest.Addr().Is4() {
		return nil, ErrSocks
	}
	if tor, err := estTor(ctx, s); err != nil {
		return nil, err
	} else if !tor {
		return nil, ErrPasTor
	}
	var d net.Dialer
	c, err := d.DialContext(ctx, "tcp4", s.String())
	if err != nil {
		return nil, err
	}
	if dl, ok := ctx.Deadline(); ok {
		c.SetDeadline(dl)
	}
	ok := false
	defer func() {
		if !ok {
			c.Close()
		}
	}()
	greet := []byte{5, 1, 0} // une méthode : sans authentification
	if isolation != "" {
		greet = []byte{5, 1, 2} // une méthode : nom/mot de passe (force l'isolation de circuit Tor)
	}
	if _, err := c.Write(greet); err != nil {
		return nil, err
	}
	r := make([]byte, 10)
	if _, err := io.ReadFull(c, r[:2]); err != nil || r[0] != 5 {
		return nil, ErrSocks
	}
	if isolation == "" {
		if r[1] != 0 {
			return nil, ErrSocks
		}
	} else {
		if r[1] != 2 { // le SOCKS doit choisir nom/mot de passe (Tor l'accepte toujours)
			return nil, ErrSocks
		}
		u := []byte(isolation)
		if len(u) > 255 {
			u = u[:255]
		}
		pw := []byte("sbx") // jeton constant : seul le NOM distingue les circuits
		auth := append([]byte{1, byte(len(u))}, u...)
		auth = append(auth, byte(len(pw)))
		auth = append(auth, pw...)
		if _, err := c.Write(auth); err != nil {
			return nil, err
		}
		if _, err := io.ReadFull(c, r[:2]); err != nil || r[0] != 1 || r[1] != 0 {
			return nil, ErrSocks
		}
	}
	a := dest.Addr().As4()
	req := append([]byte{5, 1, 0, 1}, a[:]...)
	req = append(req, byte(dest.Port()>>8), byte(dest.Port()))
	if _, err := c.Write(req); err != nil {
		return nil, err
	}
	if _, err := io.ReadFull(c, r[:4]); err != nil || r[0] != 5 {
		return nil, ErrSocks
	}
	if r[1] != 0 {
		return nil, fmt.Errorf("%w (code %d)", ErrSocks, r[1])
	}
	reste := 6 // ATYP 1 : 4 octets d'adresse + 2 de port
	switch r[3] {
	case 4:
		reste = 18
	case 3:
		if _, err := io.ReadFull(c, r[:1]); err != nil {
			return nil, ErrSocks
		}
		reste = int(r[0]) + 2
	}
	if _, err := io.ReadFull(c, make([]byte, reste)); err != nil {
		return nil, ErrSocks
	}
	c.SetDeadline(time.Time{})
	ok = true
	return c, nil
}

// prendreRelaisTor : vrai pour une connexion à relayer de ce passage. La destination doit être réglée (relais simple)
// ou figurer dans la liste blanche vivant (#4663), publique, et sous la borne de connexions relaisMax.
func (p *Puits) prendreRelaisTor(id string, dest netip.AddrPort, r *ReglageRelais) bool {
	if r == nil || !r.Actif || id == HorsPassage {
		return false
	}
	if !destVisee(r, dest) || !Permise(dest.Addr()) {
		return false
	}
	if p.C2Autorise != "" {
		if raison := p.autorisationRoot(id, dest); raison != "" {
			p.journalPuits("puits : relais C2 refusé (passage %s : autorisation root %s), simulateur", id, raison)
			return false
		}
	}
	e := p.etat(id)
	p.mu.Lock()
	defer p.mu.Unlock()
	if e.relaisTor >= relaisMax(r) {
		return false
	}
	e.relaisTor++
	return true
}

// destVisee : la destination unique (relais simple) ou l'un des C2 de la liste blanche vivant (#4663).
func destVisee(r *ReglageRelais, dest netip.AddrPort) bool {
	if voulu, err := netip.ParseAddrPort(r.Destination); err == nil && voulu == dest {
		return true
	}
	for _, s := range r.Destinations {
		if voulu, err := netip.ParseAddrPort(s); err == nil && voulu == dest {
			return true
		}
	}
	return false
}

// connexionsMax : 1 par défaut ; 2 (reconnexion d'après redémarrage, #4650) seulement si demandé ; jamais plus.
func connexionsMax(r *ReglageRelais) int {
	if r.Connexions == 2 {
		return 2
	}
	return 1
}

// relaisMax : borne du nombre de connexions relayées par passage. Relais simple : connexionsMax (1 ou 2). Mode vivant
// (#4663) : une connexion par C2 de la liste blanche (plus la reconnexion éventuelle), plafonnée dur à VivantMax+2 —
// un passage n'arme jamais une liste ouverte, et un C2 qui reconnecte en boucle ne consomme pas le banc.
func relaisMax(r *ReglageRelais) int {
	if n := len(r.Destinations); n > 0 {
		m := n + connexionsMax(r)
		if m > VivantMax+2 {
			m = VivantMax + 2
		}
		return m
	}
	return connexionsMax(r)
}

// borneR : durée et octets du relais, valeurs hors bornes ramenées au défaut.
func borneR(r *ReglageRelais) (time.Duration, int64) {
	d, o := r.DureeMax, r.OctetsMax
	if d <= 0 || d > RelaisDureeMax {
		d = 120
	}
	if o <= 0 || o > RelaisOctetsMax {
		o = 256 << 10
	}
	return time.Duration(d) * time.Second, o
}

// relayerTor : relaie robot ↔ C2 par Tor (pass-through pur, deux sens), enregistre tout dans conv. Rend (octets du
// robot, issue) ; issue = "ok" ou "refus_…" (alors rien n'est sorti — l'échec survient AVANT toute lecture de flux —
// et l'appelant décide du repli). DÉCOUPLÉ du contexte « un passage » : ne touche aucun compteur d'état, ne lit aucun
// réglage de passage ; réutilisable tel quel par le clone résident (#4677) pour une observation multi-C2 dans la durée.
// isolation (#4675) : jeton de circuit Tor (vide = sans isolation, modes fixe/passage).
func (p *Puits) relayerTor(c net.Conn, flux io.Reader, w io.Writer, conv *conversation, dest netip.AddrPort,
	r *ReglageRelais, isolation string) (int64, string) {
	duree, maxi := borneR(r)
	ctx, fin := context.WithTimeout(context.Background(), torDelai)
	amont, err := p.ComposerTor(ctx, r.Socks, dest, isolation)
	fin()
	if err != nil {
		if errors.Is(err, ErrSocksNonLocal) {
			return 0, "refus_socks_non_local"
		}
		if errors.Is(err, ErrPasTor) {
			return 0, "refus_socks_pas_tor"
		}
		if errors.Is(err, ErrSocks) {
			return 0, "refus_tor_connexion"
		}
		return 0, "refus_tor_indisponible"
	}
	defer amont.Close()
	echeance := time.Now().Add(duree)
	c.SetDeadline(echeance)
	amont.SetDeadline(echeance)
	var recus int64
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { // robot → C2
		defer wg.Done()
		buf := make([]byte, 4096)
		for recus < maxi {
			k, err := flux.Read(buf[:min(int64(len(buf)), maxi-recus)])
			if k > 0 {
				recus += int64(k)
				w.Write(buf[:k])
				conv.noter("recu", buf[:k])
				if _, e := amont.Write(buf[:k]); e != nil {
					break
				}
			}
			if err != nil {
				break
			}
		}
		// Demi-fermeture : le C2 peut encore répondre (enregistré, remis) jusqu'à sa fin ou l'échéance.
		if tc, ok := amont.(interface{ CloseWrite() error }); ok {
			tc.CloseWrite()
		} else {
			amont.Close()
		}
	}()
	go func() { // C2 → robot
		defer wg.Done()
		buf := make([]byte, 4096)
		var n int64
		for n < maxi {
			k, err := amont.Read(buf[:min(int64(len(buf)), maxi-n)])
			if k > 0 {
				n += int64(k)
				conv.noterOrigine("envoye", OrigineRelais, buf[:k])
				if _, e := c.Write(buf[:k]); e != nil {
					break
				}
			}
			if err != nil {
				break
			}
		}
		c.SetDeadline(time.Now())
		amont.Close()
	}()
	wg.Wait()
	return recus, "ok"
}

var motifPassageC2 = regexp.MustCompile(`^[0-9]{14}-[0-9a-f]{8}$`)

// autorisationRoot (#4650, défense en profondeur) : "" si <C2Autorise>/c2-autorise-<id>.json, écrit par le ctl root à
// l'armement et retiré au désarmement ou à la purge, nomme ce passage, cette destination et le mode "relais" ; sinon la
// raison du refus. Un relais resté armé après un passage tué ne sert donc jamais le passage suivant.
func (p *Puits) autorisationRoot(id string, dest netip.AddrPort) string {
	return p.autorisationRootMode(id, dest, "relais")
}

// autorisationRootMode (#4650, #4675) : comme autorisationRoot, pour le mode voulu. Fichier régulier (répertoire ni
// fichier atteints par un lien) qui nomme ce passage et porte le mode voulu (I2 : l'armement du canal des modes rejeu
// et émulé écrit c2-canal-<id>.json, jamais ce fichier). "relais" exige la destination fixe ; "transparent" (#4675) ne
// nomme AUCUNE destination (la cible est celle du robot) : seuls le passage et le mode sont validés.
func (p *Puits) autorisationRootMode(id string, dest netip.AddrPort, modeVoulu string) string {
	if !motifPassageC2.MatchString(id) {
		return "identifiant"
	}
	if st, err := os.Lstat(p.C2Autorise); err != nil || !st.IsDir() {
		return "repertoire"
	}
	b, err := lireBorne(filepath.Join(p.C2Autorise, "c2-autorise-"+id+".json"), 4096)
	if err != nil {
		return "absente"
	}
	var a struct {
		Passage     string `json:"passage"`
		Destination string `json:"destination"`
		Mode        string `json:"mode"`
	}
	if json.Unmarshal(b, &a) != nil || a.Passage != id {
		return "illisible"
	}
	if a.Mode != modeVoulu {
		return "mode"
	}
	if modeVoulu == ModeRelaisTransparent {
		return "" // transparent : passage validé, pas de destination fixe exigée (ni nommée)
	}
	if voulu, err := netip.ParseAddrPort(a.Destination); err != nil || voulu != dest {
		return "autre_destination"
	}
	return ""
}

// transparentPermis (#4675) : mode transparent armé pour CE passage et destination publique ; autorisation root
// (DeviceLab) validée SANS destination fixe quand <C2Autorise> est posé. N'incrémente aucun compteur et ne compose
// JAMAIS Tor : contrôle préalable, à faire AVANT d'ouvrir le relais. Sur le banc (C2Autorise vide), la seule porte est
// c2.json, écrit en root par le ctl (double tampon) ; l'armement n'est jamais automatique.
func (p *Puits) transparentPermis(id string, dest netip.AddrPort, r *ReglageRelais) bool {
	if r == nil || !r.Actif || r.Mode != ModeRelaisTransparent || id == HorsPassage {
		return false
	}
	if !Permise(dest.Addr()) {
		return false
	}
	if p.C2Autorise != "" {
		if raison := p.autorisationRootMode(id, dest, ModeRelaisTransparent); raison != "" {
			p.journalPuits("puits : relais transparent refusé (passage %s : autorisation root %s), simulateur", id, raison)
			return false
		}
	}
	return true
}

// tenterTransparent (#4675) : compte une TENTATIVE Tor du mode transparent (plafond TransparentTentativesMax), appelée
// à CHAQUE connexion transparente AVANT de composer Tor. Borne l'amplification même sous balayage : au-delà du plafond,
// plus aucun contact n'atteint Tor (la connexion est contenue, jamais relayée, pas d'audit).
func (p *Puits) tenterTransparent(id string) bool {
	e := p.etat(id)
	p.mu.Lock()
	defer p.mu.Unlock()
	if e.relaisTentatives >= TransparentTentativesMax {
		return false
	}
	e.relaisTentatives++
	return true
}

// retenteTransparent (#4666) : compte une prise de contact de dest et dit si elle peut atteindre Tor : destination déjà
// retenue (reconnexion d'un C2 relayé) ou contactée au moins TransparentContactsMin fois. Table bornée
// (TransparentVusMax) : une destination nouvelle au-delà n'est plus comptée, donc reste contenue.
func (p *Puits) retenteTransparent(id string, dest netip.AddrPort) (bool, bool) {
	e := p.etat(id)
	p.mu.Lock()
	defer p.mu.Unlock()
	if e.relaisC2[dest] {
		return true, false
	}
	if e.relaisVus == nil {
		e.relaisVus = map[netip.AddrPort]int{}
	}
	n, connu := e.relaisVus[dest]
	if !connu && len(e.relaisVus) >= TransparentVusMax {
		return false, true // table pleine : raison distincte (capture manquée tracée)
	}
	n++
	e.relaisVus[dest] = n
	seuil := p.ContactsMin
	if seuil <= 0 {
		seuil = TransparentContactsMin
	}
	return n >= seuil, false
}

// placeTransparent (#4675) : PRÉ-contrôle du budget de C2 distincts, AVANT d'ouvrir Tor. Vrai si la destination est
// déjà retenue (reconnexion d'un C2 connu) ou si le budget TransparentC2Max n'est pas plein. Faux = C2 NOUVEAU au-delà
// du plafond : la connexion est contenue sans jamais composer Tor (ni relayer). Ne retient rien (la rétention définitive
// n'a lieu qu'après un dialogue bidi, retenirTransparent).
func (p *Puits) placeTransparent(id string, dest netip.AddrPort) bool {
	e := p.etat(id)
	p.mu.Lock()
	defer p.mu.Unlock()
	if e.relaisC2[dest] {
		return true
	}
	return len(e.relaisC2) < TransparentC2Max
}

// retenirTransparent (#4675) : retient une destination comme C2 DISTINCT réellement relayé (dialogue bidirectionnel
// constaté APRÈS le pass-through), pour l'audit et le plafond TransparentC2Max. Compteur par destination DISTINCTE,
// jamais global : une reconnexion du même C2 est relayée et ré-enregistrée mais ne reconsomme pas le budget (même
// circuit) ; un C2 NOUVEAU au-delà du plafond est refusé (contenu, pas d'audit). Un C2 mort (Tor échoue) n'arrive
// jamais ici : il ne retient rien et ne bloque pas les autres.
func (p *Puits) retenirTransparent(id string, dest netip.AddrPort) bool {
	e := p.etat(id)
	p.mu.Lock()
	defer p.mu.Unlock()
	if e.relaisC2 == nil {
		e.relaisC2 = map[netip.AddrPort]bool{}
	}
	if e.relaisC2[dest] {
		return true // déjà retenu : reconnexion du même C2
	}
	if len(e.relaisC2) >= TransparentC2Max {
		return false
	}
	e.relaisC2[dest] = true
	return true
}
