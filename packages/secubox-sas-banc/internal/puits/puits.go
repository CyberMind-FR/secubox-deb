// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

// Package puits : le puits du banc simulateur HG-06 (#4574), seule chose joignable depuis br-banc. Il ment au DNS,
// relaie les téléchargements (GET HTTP/HTTPS, RETR FTP, RRQ TFTP — et eux seuls) vers des adresses PUBLIQUES, dans le
// quota du passage, en les rangeant en zip AES `infected`, et accepte/journalise tout le reste sans jamais le relayer.
// La sûreté prime : toute sortie passe par Puits.composer / Puits.composerUDP, qui revérifient l'adresse.
package puits

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

// Valeurs du banc (Tâche 1 pour les ports, contrôleur pour les quotas).
const (
	AdresseBanc   = "10.101.0.1"
	ChargesMax    = 5
	TailleMax     = 20 << 20 // 20 Mo par charge
	DebitMax      = 1 << 20  // 1 Mo/s par passage
	DelaiRelais   = 30 * time.Second
	HorsPassage   = "hors-passage"
	LignesMax     = 20000 // lignes de journal par passage (inondation : le reste est compté, pas écrit)
	ConnexionsMax = 256   // flux TCP simultanés par écouteur
)

// Ports : ports dédiés du puits (redirection nft de la Tâche 1).
type Ports struct{ DNS, HTTP, HTTPS, FTP, TFTP, Autre int }

// PortsBanc : DNS 53→15353, 80→18080, 443→18443, 21→12121, 69/udp→16969, tout autre→19999.
var PortsBanc = Ports{DNS: 15353, HTTP: 18080, HTTPS: 18443, FTP: 12121, TFTP: 16969, Autre: 19999}

// Ligne : une ligne de flux.jsonl (mêmes clés et verdicts que banc_rapport, Tâche 2).
type Ligne struct {
	T       string `json:"t"`
	Proto   string `json:"proto"`
	Dest    string `json:"dest"`
	Port    int    `json:"port"`
	Octets  int64  `json:"octets"`
	Verdict string `json:"verdict"`           // relaye | catalogue | puits | refuse | emule (#4661)
	Raison  string `json:"raison,omitempty"`  // refus (quota, amont_delai…) ou origine d'une remise du catalogue
	Fichier string `json:"fichier,omitempty"` // échange d'un flux de commande enregistré (c2/…), relatif au passage
	Envoyes int64  `json:"envoyes,omitempty"` // octets renvoyés au clone par le simulateur de C2 (#4634)
	Echange string `json:"echange,omitempty"` // conversation horodatée (c2/….echange.json, #4634)
	// SBX C2 Catcher (#4661) : champs validés par l'adaptateur (hex, [a-z0-9_], entiers bornés) ; jeton = empreinte.
	Agent    string `json:"agent_id,omitempty"`  // iothunt
	Arch     string `json:"arch,omitempty"`      // iothunt
	Ver      string `json:"ver,omitempty"`       // iothunt
	Task     string `json:"task,omitempty"`      // iothunt (identifiant de tâche rapporté, jamais renvoyé)
	Rc       *int   `json:"rc,omitempty"`        // iothunt
	Jeton    string `json:"jeton,omitempty"`     // iothunt : 12 hex de SHA-256 du jeton
	Krpc     string `json:"krpc,omitempty"`      // DHT (Mozi) : q_<méthode> | r | e
	Noeud    string `json:"node_id,omitempty"`   // DHT : identifiant de nœud (40 hex)
	InfoHash string `json:"info_hash,omitempty"` // DHT : get_peers / announce_peer (40 hex)

	// Ordre DHT Mozi (#4666) : config étiquetée captée sur la DHT (observe seulement, jamais exécutée ni relayée).
	Ordre    []SectionConfig `json:"ordre_dht,omitempty"`   // sections [tag]valeur décodées (bornées, brutes)
	OrdreAtk bool            `json:"ordre_actif,omitempty"` // au moins un tag d'ordre actif (atk/idp/dip/cnc)
	OrdreSig bool            `json:"ordre_signe,omitempty"` // bloc de signature ASN.1 détecté (NON vérifié, v1)
}

// Puits : configuration et état. Les champs fonctionnels ne sont remplacés que par les tests.
type Puits struct {
	Adresse string // seule adresse d'écoute ; jamais non spécifiée
	Ports   Ports
	rangC2  rangC2 // rang de la connexion C2 du passage (script.go), jamais copié
	CanalC2 int    // port de l'écouteur de canal C2 (19998) ; 0 = désactivé (#4650)
	// InjectionPas : période de relève de la requête du C2 émulé (emule.go) ; 0 = InjectionPasDefaut.
	InjectionPas time.Duration
	Log          func(format string, a ...any) // diagnostic (défaut : log.Printf)
	Etat         string                        // /var/lib/secubox-sas-banc
	Run          string                        // /run/secubox-sas-banc
	// C2Autorise : répertoire des autorisations ROOT du relais C2 de DeviceLab (#4650, /run/secubox-devicelab-c2) ;
	// posé, le relais exige c2-autorise-<passage courant>.json nommant la même destination. Vide (banc) : sans objet.
	C2Autorise string
	// PortsAmont : ports des serveurs réels (80, 443, 21, 69) ; remplacés par les tests.
	PortsAmont map[string]int
	Debit      int64
	Resoudre   func(ctx context.Context, hote string) ([]netip.Addr, error)
	Garde      func(netip.Addr) bool
	// Composer / ComposerUDP : seules sorties réseau du puits (adresse déjà vérifiée, revérifiée au connect).
	Composer    func(ctx context.Context, ip netip.Addr, port int) (net.Conn, error)
	ComposerUDP func() (net.PacketConn, error)
	// ComposerTor : seule sortie du relais C2 (#4634), par le SOCKS local de Tor ; remplacée par les tests. isolation
	// (#4675) : jeton SOCKS d'isolation de flux Tor (vide = sans authentification, comportement historique des modes
	// fixe/passage ; non vide = un couple nom/mot de passe → un circuit Tor dédié par C2, mode transparent).
	ComposerTor func(ctx context.Context, socks string, dest netip.AddrPort, isolation string) (net.Conn, error)
	// OrigDst : destination d'origine d'un flux TCP redirigé (SO_ORIGINAL_DST) ; remplacée par les tests seulement.
	OrigDst func(net.Conn) (netip.AddrPort, error)
	// SurBanc (#4666, Partie B) : vrai seulement là où le marqueur de banc existe (gk6). Gate l'adhésion DHT réelle (V5)
	// côté puits, en plus de la grille d'armement (vivarium.py) : défense en profondeur. Posé par Nouveau ; tests.
	SurBanc bool
	// ContactsMin : seuil de retente du mode transparent ; 0 = TransparentContactsMin (tests seulement autrement).
	ContactsMin int
	// ResoudreTor : résolution SOCKS RESOLVE par Tor (#4666, dns_tor.go) ; remplacée par les tests.
	ResoudreTor func(ctx context.Context, socks, nom string) (netip.Addr, error)
	semDNS      chan struct{}
	// adresseDNS : adresse du puits rendue par défaut aux questions A (UDP, TCP et DoT intercepté).
	adresseDNS netip.Addr
	// OrigUDP : destination d'origine d'un datagramme TFTP, lue dans ses octets de contrôle (marque nft) ; tests.
	OrigUDP func(oob []byte) (netip.Addr, bool)
	// OrigUDPPort (#4666, Partie B) : destination d'origine COMPLÈTE (IP:port) d'un datagramme de l'écouteur « autre »,
	// lue dans IP_RECVORIGDSTADDR (TPROXY, le port est préservé contrairement à la marque) ; remplacée par les tests.
	OrigUDPPort func(oob []byte) (netip.AddrPort, bool)
	// RepondreSource (#4666, Partie B) : renvoie au clone une réponse DHT réelle AVEC pour source l'adresse du nœud
	// interrogé (IP_TRANSPARENT), pour que le robot l'accepte. Nil (tests, non-linux) ⇒ repli sur repondreUDP (source
	// = le puits) : suffisant pour vérifier le contenu relayé.
	RepondreSource func(pc net.PacketConn, uc *net.UDPConn, src *net.UDPAddr, srcAddr net.Addr, source netip.AddrPort, rep []byte) bool

	mu    sync.Mutex
	etats map[string]*etatPassage
	// emuleConsommee : autorisation root du C2 émulé déjà servie (emule.go) ; le puits ne peut pas la retirer
	// (répertoire root en lecture seule) : jamais servie deux fois.
	emuleConsommee empreinteAut
	memoDNS        map[netip.Addr]memo
	pasv           map[string]*attentePASV
	fermes         []func() error
	httpHaut       *ecouteurInterne    // GET HTTP reçus sur l écouteur « autre » (http_haut.go)
	Lies           map[string]net.Addr // adresse effective de chaque écouteur (dns-udp, dns-tcp, http, https, ftp, tftp, autre-tcp, autre-udp)
	tlsConf        *tls.Config
	pretPose       bool
}

type memo struct {
	nom string
	t   time.Time
}

type etatPassage struct {
	charges     int
	resolutions int
	lignes      int
	c2          int        // échanges de flux de commande enregistrés (c2/)
	c2g         *groupesC2 // tous les flux de commande, regroupés (sans plafond de comptage)
	relaisTor   int        // connexions relayées par Tor déjà prises pour ce passage (#4634 ; plafond : relaisMax)
	// Mode transparent (#4675) : C2 DISTINCTS réellement relayés (dialogue bidi), par destination — jamais un compteur
	// global indifférencié (plafond TransparentC2Max) ; et tentatives Tor, balayage compris (plafond TransparentTentativesMax).
	relaisC2         map[netip.AddrPort]bool
	relaisTentatives int
	// Contacts transparents par destination (#4666) : une destination n'atteint Tor qu'à partir de sa
	// TransparentContactsMin-ième prise de contact (un C2 se reconnecte, un balayage ne touche qu'une fois). Table bornée
	// (TransparentVusMax) : au-delà, une destination nouvelle n'est plus comptée, donc jamais relayée.
	relaisVus map[netip.AddrPort]int
	// Résolutions DNS par Tor (#4666, dns_tor.go) : nom -> adresse réelle (invalide = échec), au plus DNSTorMax noms.
	dnsTor map[string]netip.Addr
	// Serveurs DoT dont le robot a refusé le certificat du puits (#4666, dns_dot.go) : relayés ensuite.
	dotRefus map[netip.AddrPort]bool
	// Adhésion DHT réelle (#4666, Partie B, V5) : pairs DHT RÉELS distincts déjà joints pour ce passage (plafond
	// AdhesionPairsMax) et datagrammes relayés sortants (plafond AdhesionDatagrammesMax) ; bornes par passage.
	adhesionPairs       map[netip.AddrPort]bool
	adhesionDatagrammes int
	// Collecte hors session par Tor (#4666, hors_session_tor.go) : tentatives (HorsSessionMax), en cours
	// (HorsSessionSimultanesMax), destinations distinctes (HorsSessionDestMax).
	hsTentatives int
	hsEnCours    int
	hsDest       map[netip.AddrPort]bool
	modules      int                  // modules captés du C2 vivant (#4663 ; plafond : ModulesMax)
	alertes      map[string]time.Time // dernière alerte de signalement par type (#4663 ; débit SignalFenetre)
	nAlertes     int                  // alertes écrites (#4663 ; plafond : AlertesMax)
	seul         chan struct{}        // un relais à la fois
	debit        *debit
	jmu          sync.Mutex
}

var (
	ErrAdresseEcoute = errors.New("adresse d'écoute refusée (jamais non spécifiée)")
	ErrRefuse        = errors.New("relais refusé")
)

// Nouveau : puits avec les valeurs du banc.
// MarqueurBanc : présent (gk6) seulement, il autorise l'adhésion DHT réelle (V5) ; absent (gk2…) elle est refusée.
const MarqueurBanc = "/etc/secubox/devicelab/banc"

func Nouveau(adresse, etat, run string) *Puits {
	return &Puits{Adresse: adresse, Ports: PortsBanc, Etat: etat, Run: run, Debit: DebitMax, SurBanc: surBanc(),
		PortsAmont: map[string]int{"http": 80, "https": 443, "ftp": 21, "tftp": 69}}
}

// surBanc : vrai si le marqueur de banc existe (gk6). Défense en profondeur de l'adhésion DHT réelle (V5).
func surBanc() bool {
	_, err := os.Stat(MarqueurBanc)
	return err == nil
}

func (p *Puits) init() {
	if p.etats == nil {
		p.etats = map[string]*etatPassage{}
		p.memoDNS = map[netip.Addr]memo{}
		p.pasv = map[string]*attentePASV{}
		p.Lies = map[string]net.Addr{}
	}
	if p.Garde == nil {
		p.Garde = Permise
	}
	if p.Resoudre == nil {
		p.Resoudre = resoudreSysteme
	}
	if p.Composer == nil {
		p.Composer = p.composerReel
	}
	if p.ComposerUDP == nil {
		p.ComposerUDP = func() (net.PacketConn, error) { return net.ListenPacket("udp4", ":0") }
	}
	if p.ResoudreTor == nil {
		p.ResoudreTor = resoudreTor
	}
	if p.semDNS == nil {
		p.semDNS = make(chan struct{}, dnsTorSimultanes)
	}
	if p.ComposerTor == nil {
		p.ComposerTor = composerTor
	}
	if p.OrigDst == nil {
		p.OrigDst = origDstSys
	}
	if p.OrigUDPPort == nil {
		p.OrigUDPPort = origineDstUDP // #4666 Partie B : IP:port d'origine (TPROXY) ; tests l'injectent
	}
	if p.RepondreSource == nil {
		p.RepondreSource = repondreTransparent // #4666 Partie B : réponse réelle au clone, source = le nœud interrogé
	}
	if p.OrigUDP == nil {
		p.OrigUDP = origineMarque
	}
	if p.Debit <= 0 {
		p.Debit = DebitMax
	}
}

var idPassage = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// Passage : identifiant courant lu dans <Run>/passage (écrit par l'orchestrateur, Tâche 4) ; HorsPassage sinon.
func (p *Puits) Passage() string {
	b, err := os.ReadFile(filepath.Join(p.Run, "passage"))
	if err != nil {
		return HorsPassage
	}
	id := strings.TrimSpace(string(b))
	if !idPassage.MatchString(id) || strings.Contains(id, "..") || id == HorsPassage {
		return HorsPassage
	}
	return id
}

func (p *Puits) etat(id string) *etatPassage {
	p.mu.Lock()
	defer p.mu.Unlock()
	e := p.etats[id]
	if e == nil {
		// Un seul passage courant à la fois : l'état des autres est oublié (pas de croissance sans fin).
		for k := range p.etats {
			if k != HorsPassage {
				delete(p.etats, k)
			}
		}
		e = &etatPassage{debit: &debit{taux: p.Debit}, seul: make(chan struct{}, 1)}
		p.etats[id] = e
	}
	return e
}

// reserver : prend une des ChargesMax places du passage ; faux = quota atteint (ou hors passage).
func (p *Puits) reserver(id string) bool {
	if id == HorsPassage {
		return false
	}
	e := p.etat(id)
	p.mu.Lock()
	defer p.mu.Unlock()
	if e.charges >= ChargesMax {
		return false
	}
	e.charges++
	return true
}

func (p *Puits) dossier(id string) string { return filepath.Join(p.Etat, "passages", id) }

// assainir : dest imprimable, sans guillemet ni barre oblique inverse, borné à 512 octets.
func assainir(s string) string {
	b := make([]byte, 0, min(len(s), 512))
	for i := 0; i < len(s) && len(b) < 512; i++ {
		c := s[i]
		if c < 0x21 || c > 0x7e || c == '"' || c == '\\' {
			c = '?'
		}
		b = append(b, c)
	}
	return string(b)
}

// Journaliser : une ligne par flux dans passages/<id>/flux.jsonl (au plus LignesMax).
func (p *Puits) Journaliser(id, proto, dest string, port int, octets int64, verdict string) {
	p.JournaliserLigne(id, Ligne{Proto: proto, Dest: dest, Port: port, Octets: octets, Verdict: verdict})
}

// JournaliserLigne : comme Journaliser, avec raison et fichier.
func (p *Puits) JournaliserLigne(id string, l Ligne) {
	e := p.etat(id)
	e.jmu.Lock()
	defer e.jmu.Unlock()
	if e.lignes >= LignesMax {
		return
	}
	e.lignes++
	l.T, l.Dest, l.Raison, l.Fichier = time.Now().UTC().Format(time.RFC3339Nano), assainir(l.Dest), assainir(l.Raison),
		assainir(l.Fichier)
	l.Echange = assainir(l.Echange)
	l.Agent, l.Arch, l.Ver, l.Task, l.Jeton = assainir(l.Agent), assainir(l.Arch), assainir(l.Ver), assainir(l.Task),
		assainir(l.Jeton)
	l.Krpc, l.Noeud, l.InfoHash = assainir(l.Krpc), assainir(l.Noeud), assainir(l.InfoHash)
	b, err := json.Marshal(l)
	if err != nil {
		return
	}
	d := p.dossier(id)
	if err := os.MkdirAll(d, 0o750); err != nil {
		return
	}
	f, err := os.OpenFile(filepath.Join(d, "flux.jsonl"), os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o640)
	if err != nil {
		return
	}
	defer f.Close()
	f.Write(append(b, '\n'))
}

// noterDNS / nomRecent : dernier nom demandé par un clone (pour FTP/TFTP vers une adresse menteuse ou inconnue).
func (p *Puits) noterDNS(client netip.Addr, nom string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.memoDNS) > 4096 {
		p.memoDNS = map[netip.Addr]memo{}
	}
	p.memoDNS[client.Unmap()] = memo{nom: nom, t: time.Now()}
}

func (p *Puits) nomRecent(client netip.Addr) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	m, ok := p.memoDNS[client.Unmap()]
	if !ok || time.Since(m.t) > 2*time.Minute {
		return ""
	}
	return m.nom
}

func adresseDe(a net.Addr) netip.Addr {
	if ap, err := netip.ParseAddrPort(a.String()); err == nil {
		return ap.Addr().Unmap()
	}
	return netip.Addr{}
}
