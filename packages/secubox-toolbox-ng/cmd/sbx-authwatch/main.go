// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

// SecuBox-Deb :: toolbox-ng :: sbx-authwatch (#1220)
//
// CE QU'IL COMBLE. sbxwaf est place derriere HAProxy : il ne voit que le HTTP.
// La force brute SSH, les echecs SASL de postfix, les tentatives IMAP de
// dovecot et les balayages de ports lui sont invisibles. C'etait la surface
// couverte par l'ancien relais externe, perdue en le retirant (#1218). sbx-authwatch la
// reprend, avec deux sources qui se completent :
//
//  1. ANALYSE DE JOURNAUX — ce que les services deja presents ont constate.
//     Patient : on compte, on ne bannit qu'a la repetition, parce qu'un echec
//     isole peut etre un humain.
//  2. LEURRES DE SERVICE — des ports ouverts sans rien derriere (RDP, VNC,
//     telnet…). Certain : personne ne se connecte a un service qu'on n'offre
//     pas. On bannit au premier contact.
//
// TOUT CONVERGE EN DEUX POINTS, et c'est le coeur du dispositif :
//   - le MEME ensemble nft que le WAF, `inet secubox waf_ban{,6}`, applique par
//     la meme chaine — un seul endroit ou regarder qui est banni ;
//   - le MEME journal de menaces, au format exact du WAF — d'ou une
//     correlation retrouvee sans qu'aucun consommateur (panneau, camembert des
//     pays, attaquants persistants, rapport PDF) ait a changer d'une ligne.
package main

import (
	"context"
	"errors"
	"flag"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/CyberMind-FR/secubox-deb/secubox-toolbox-ng/internal/reseau"
)

func main() {
	var (
		journaux = flag.String("journaux", "hote",
			"sources de journaux : `hote` et/ou nom:chemin séparés par des virgules "+
				"(ex. « hote,mail:/data/lxc/mail/rootfs/var/log/journal »)")
		depuis  = flag.String("depuis", "now", "point de départ de la première lecture (syntaxe journalctl)")
		seuil   = flag.Int("seuil", 6, "poids cumulé déclenchant le bannissement")
		fenetre = flag.Duration("fenetre", 10*time.Minute, "durée de la fenêtre glissante")
		duree   = flag.Duration("duree-ban", 4*time.Hour, "durée du bannissement nft (mots de passe, campagnes, comptes inexistants)")
		dureeL  = flag.Duration("duree-ban-leurre", DureeLeurreDefaut,
			"durée du ban au premier contact sur un leurre de service (#3988)")
		dureeLR = flag.Duration("duree-ban-leurre-recidive", DureeLeurreRecidiveDefaut,
			"durée du ban de leurre à la récidive dans les 30 jours (#3988)")
		repit   = flag.Duration("repit", 30*time.Minute, "délai avant qu'une adresse déjà bannie puisse re-déclencher")
		table   = flag.String("nft-table", "secubox", "table nft alimentée")
		set4    = flag.String("nft-set4", "waf_ban", "ensemble IPv4 alimenté")
		set6    = flag.String("nft-set6", "waf_ban6", "ensemble IPv6 alimenté")
		nftPath = flag.String("nft-path", "nft", "chemin du binaire nft")
		menaces = flag.String("journal-menaces", "/var/log/secubox/waf/waf-threats.log",
			"journal de menaces du WAF, alimenté pour la corrélation")
		blanche  = flag.String("liste-blanche", "", "adresses et préfixes exemptés, séparés par des virgules")
		blancheF = flag.String("liste-blanche-fichier", "/etc/secubox/authwatch/liste-blanche",
			"fichier de liste blanche (absent = ignoré)")
		filtresF = flag.String("services",
			"/etc/secubox/authwatch/services.json",
			"filtres d'authentification des services hébergés (gitea, nextcloud…) — "+
				"déclaratif : ajouter un service ne demande pas de recompilation")
		comptesF = flag.String("comptes",
			"/data/volumes/mail/config/users,/data/lxc/mail/rootfs/etc/postfix/vmailbox",
			"fichier(s) listant les comptes RÉELS, séparés par des virgules — "+
				"un échec sur un compte absent de cette liste est un signal certain")
		campSeuil = flag.Int("campagne-sources", 5,
			"nombre de sources distinctes visant un même compte établissant une campagne (0 = désactivé)")
		campFen = flag.Duration("campagne-fenetre", time.Hour,
			"fenêtre d'observation des campagnes par compte visé")
		geoipASN = flag.String("geoip-asn", "/var/lib/GeoIP/GeoLite2-ASN.mmdb",
			"base MaxMind des ASN, lue LOCALEMENT (\"\" = désactivée) : réseau de la source sur chaque alerte (#3919)")
		reseauxClasses = flag.String("reseaux-classes",
			"/usr/share/secubox/waf/reseaux-classes.toml,/etc/secubox/waf/reseaux-classes.toml",
			"catalogues de classes de réseaux, séparés par des virgules ; le dernier gagne ASN par ASN (#3919)")
		campEtat = flag.String("campagnes-etat", "/run/secubox-authwatch/campagnes.json",
			"état des campagnes par compte visé, écrit toutes les 60 s par renommage atomique (\"\" = désactivé)")
		leurres = flag.String("leurres", "",
			"ports leurres : `defaut` pour la liste connue, ou « 3389:rdp,5900:vnc »")
		// #1290 — RÉGIME BANNIÈRE. Sans lui, le leurre accepte et ferme : on
		// sait qu'on a été touché, jamais par quoi. Avec, on envoie une annonce
		// STATIQUE et l'on capture la première trame du client sans jamais
		// l'interpréter — c'est elle qui décrit l'outil. Défaut INACTIF : un
		// port qui répond est une promesse de plus à tenir.
		leurreBannieres = flag.Bool("leurre-bannieres", false,
			"envoyer une bannière statique sur les ports leurres et capturer la "+
				"première trame du client (jamais interprétée). Défaut inactif.")
		acteurSock = flag.String("actor-socket", "/run/secubox/actord.sock",
			"socket d'ingestion sbx-actord — corrélation multi-couche, émission "+
				"fire-and-forget (\"\" = désactivée)")
		acteurSecret = flag.String("credential-secret", "/etc/secubox/secrets/actor-credential",
			"secret HMAC des identifiants : le compte visé est haché, jamais émis en clair")
		simule = flag.Bool("simulation", false, "détecter et journaliser sans jamais bannir")
		modesF = flag.String("leurres-modes", "/etc/secubox/authwatch/leurres-modes.json",
			"réglage observer|bannir par leurre (#3741), relu à chaud ; absent = tous bannissent")
		mailConteneur = flag.String("mail-conteneur", "",
			"adresse IPv4 du conteneur de courrier : pendant son arrêt, des leurres de messagerie "+
				"répondent à sa place (#3924) ; 110 et 143 permanents (\"\" = désactivé)")
		mailNom   = flag.String("mail-nom", "", "nom du conteneur de courrier (défaut : « mail »)")
		mailLxc   = flag.String("mail-lxcpaths", "/data/lxc,/var/lib/lxc", "chemins LXC où chercher sa configuration")
		reglagesF = flag.String("reglages", "/etc/default/secubox-authwatch",
			"réglages de l'opérateur (SBX_MAIL_CONTENEUR, SBX_MAIL_NOM) ; ignorés si le fichier n'est pas à root seul en écriture")
		mailSonde = flag.Duration("mail-sonde", 30*time.Second,
			"période de la sonde du conteneur de courrier ; la redirection expire seule après trois périodes")
		mailEtat = flag.String("mail-etat", "/run/secubox-authwatch/leurres-mail.json",
			"état des leurres de messagerie et décompte des connexions TLS, root seul (\"\" = désactivé)")
		sansGarde = flag.Bool("sans-verification-nft", false,
			"démarrer même si aucune règle ne consulte l'ensemble (DANGEREUX : les bannissements seraient sans effet)")
	)
	flag.Parse()

	log.SetFlags(log.LstdFlags)
	log.SetPrefix("")

	lb, err := NewListeBlanche(*blanche)
	if err != nil {
		log.Fatalf("sbx-authwatch: %v", err)
	}
	if err := lb.ChargeFichier(*blancheF); err != nil {
		log.Fatalf("sbx-authwatch: %v", err)
	}

	banneur := NewBanneur(*nftPath, *table, *set4, *set6, *duree, *simule)
	banneur.RegleLeurres(*dureeL, *dureeLR)
	// #4217 : une adresse de la liste blanche ou levée par l'opérateur (wafctl unban) n'est jamais réaffirmée.
	banneur.Exempte = lb.Contient
	banneur.Levees = func() map[string]time.Time { return LeveesJournal("/var/lib/secubox/waf/bans.jsonl") }
	ctx, arret := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer arret()

	// LA VERIFICATION QUI COMPTE (#1218). On refuse de demarrer si rien ne
	// consulte l'ensemble : compter des bannissements sans effet est pire que
	// ne rien faire, parce que ça se voit dans les journaux comme une reussite.
	if !*simule {
		// Au démarrage de la machine, sbxwaf peut ne pas avoir encore créé sa
		// table : on l'attend deux minutes avant de conclure, plutôt que de
		// boucler en redémarrages (#1693). La garde elle-même ne change pas.
		err := banneur.Verifie(ctx)
		for limite := time.Now().Add(2 * time.Minute); err != nil && time.Now().Before(limite); err = banneur.Verifie(ctx) {
			log.Printf("sbx-authwatch: en attente de la table du WAF — %v", err)
			select {
			case <-ctx.Done():
				return
			case <-time.After(10 * time.Second):
			}
		}
		if err != nil {
			if !*sansGarde {
				log.Fatalf("sbx-authwatch: %v\n"+
					"  → corriger, ou lancer avec --simulation pour observer sans bannir,\n"+
					"    ou --sans-verification-nft si l'application est assurée autrement.", err)
			}
			log.Printf("sbx-authwatch: AVERTISSEMENT — %v (démarrage forcé)", err)
		}
	}

	filtres, err := ChargerFiltres(*filtresF)
	if err != nil {
		log.Fatalf("sbx-authwatch: %v", err)
	}
	for _, a := range filtres.Avertissements() {
		// Un filtre refusé se DIT : silencieux, il ferait croire à une
		// couverture qui n'existe pas.
		log.Printf("sbx-authwatch: filtre refusé — %s", a)
	}
	if n := filtres.Nombre(); n > 0 {
		log.Printf("sbx-authwatch: %d service(s) hébergé(s) surveillé(s)", n)
	}

	comptes, err := NewComptes(strings.Split(*comptesF, ","))
	if err != nil {
		log.Fatalf("sbx-authwatch: %v", err)
	}
	if comptes.Charge() {
		log.Printf("sbx-authwatch: %d compte(s) réel(s) connus — un échec sur un compte "+
			"absent de la liste sera traité comme certain", comptes.Taille())
	} else {
		log.Printf("sbx-authwatch: AUCUN compte réel connu (%s) — on reste patient, "+
			"aucune certitude ne sera tirée du nom visé", *comptesF)
	}

	compteur := NewCompteur(*fenetre, *seuil, *repit)
	var campagnes *Campagnes
	if *campSeuil > 0 {
		campagnes = NewCampagnes(*campFen, *campSeuil)
	}
	journalMenaces := NewJournalMenaces(*menaces)
	journalMenaces.SetCampagnes(campagnes)

	// #3919 : annuaire de réseaux, rechargé au SIGHUP et toutes les 24 h.
	if *geoipASN != "" {
		var catalogues []string
		for _, c := range strings.Split(*reseauxClasses, ",") {
			if c = strings.TrimSpace(c); c != "" {
				catalogues = append(catalogues, c)
			}
		}
		ann := reseau.Ouvrir(*geoipASN, catalogues...)
		journalMenaces.SetReseau(ann)
		defer ann.Close()
		hupReseau := make(chan os.Signal, 1)
		signal.Notify(hupReseau, syscall.SIGHUP)
		go func() {
			tic := time.NewTicker(24 * time.Hour)
			defer tic.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-hupReseau:
				case <-tic.C:
				}
				ann.Recharger()
			}
		}()
	}

	// #3919 : état des campagnes publié toutes les 60 s. Un répertoire non
	// inscriptible se dit UNE fois et ne fait jamais tomber le service.
	if campagnes != nil && *campEtat != "" {
		go func() {
			var dit bool
			tic := time.NewTicker(60 * time.Second)
			defer tic.Stop()
			for {
				if err := EcrireEtat(campagnes, *campEtat, time.Now()); err != nil && !dit {
					dit = true
					log.Printf("sbx-authwatch: état des campagnes non écrit (%s) : %v", *campEtat, err)
				}
				select {
				case <-ctx.Done():
					return
				case <-tic.C:
				}
			}
		}()
	}
	signaux := make(chan Signal, 256)

	// ── sources de journaux ────────────────────────────────────────────────
	sources, err := analyseSources(*journaux)
	if err != nil {
		log.Fatalf("sbx-authwatch: %v", err)
	}
	sources = append(sources, filtres.Sources()...)
	if len(sources) == 0 {
		log.Printf("sbx-authwatch: aucune source de journal — seuls les leurres " +
			"pourront déclencher")
	}
	lignes := make(chan string, 512)
	for _, s := range sources {
		go Suivre(ctx, s, *depuis, lignes)
		log.Printf("sbx-authwatch: source de journal « %s »%s", s.Nom, suffixeRepertoire(s))
	}
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case l := <-lignes:
				// Les motifs UNIVERSELS d'abord : un filtre de service ne doit
				// pas masquer une ligne postfix qui aurait été mieux classée.
				sig, ok := Reconnaitre(l)
				if !ok {
					sig, ok = filtres.Reconnaitre(l)
				}
				if ok {
					select {
					case signaux <- sig:
					case <-ctx.Done():
						return
					}
				}
			}
		}
	}()

	// ── leurres ────────────────────────────────────────────────────────────
	modesLeurres = NewModesLeurres(*modesF)
	listeLeurres, err := AnalyseLeurres(*leurres)
	if err != nil {
		log.Fatalf("sbx-authwatch: %v", err)
	}
	for _, l := range listeLeurres {
		go func(l Leurre) {
			if err := EcouteLeurreAvecBanniere(ctx, l, signaux, *leurreBannieres); err != nil {
				log.Printf("sbx-authwatch: %v", err)
			}
		}(l)
	}

	// ── leurres de messagerie (#3924) ──────────────────────────────────────
	// Une valeur invalide coupe CES leurres, jamais la surveillance.
	finMail := make(chan struct{})
	close(finMail)
	reglages := lireReglages(*reglagesF, 0)
	if *mailConteneur == "" {
		*mailConteneur = reglages["SBX_MAIL_CONTENEUR"]
	}
	if *mailNom == "" {
		if *mailNom = reglages["SBX_MAIL_NOM"]; *mailNom == "" {
			*mailNom = "mail"
		}
	}
	if *mailConteneur != "" {
		serveurMail := NewServeurMail(signaux, lb)
		bascule, err := NewBasculeMail(*mailConteneur, *mailNom, listeNonVide(*mailLxc), *mailSonde, banneur, serveurMail)
		if err != nil {
			log.Printf("sbx-authwatch: leurres de messagerie désactivés — %v", err)
		} else {
			serveurMail.Permanents(ctx)
			go func() {
				tic := time.NewTicker(10 * time.Second)
				defer tic.Stop()
				for {
					select {
					case <-ctx.Done():
						return
					case <-tic.C:
						journalMenaces.mail.Vide(journalMenaces, time.Now(), false)
					}
				}
			}()
			if *simule {
				log.Printf("sbx-authwatch: simulation — aucune redirection de messagerie")
			} else {
				finMail = make(chan struct{})
				go func() { defer close(finMail); bascule.Boucle(ctx) }()
			}
			if *mailEtat != "" {
				go func() {
					var dit bool
					tic := time.NewTicker(60 * time.Second)
					defer tic.Stop()
					for {
						if err := bascule.EcrireEtat(serveurMail, journalMenaces.mail, *mailEtat, time.Now()); err != nil && !dit {
							dit = true
							log.Printf("sbx-authwatch: état des leurres de messagerie non écrit (%s) : %v", *mailEtat, err)
						}
						select {
						case <-ctx.Done():
							return
						case <-tic.C:
						}
					}
				}()
			}
			log.Printf("sbx-authwatch: leurres de messagerie armés (conteneur %s, sonde %s)", *mailConteneur, *mailSonde)
		}
	}

	log.Printf("sbx-authwatch: seuil %d sur %s, campagne à %d sources sur %s, ban %s, "+
		"liste blanche %d entrée(s), %d leurre(s)%s",
		*seuil, *fenetre, *campSeuil, *campFen, *duree, lb.Taille(), len(listeLeurres),
		map[bool]string{true: " — SIMULATION, aucun bannissement", false: ""}[*simule])

	// ── ré-affirmation des bans (#1693) ────────────────────────────────────
	// Un rechargement du pare-feu efface la table ; sbxwaf la recrée en moins
	// de 30 s avec ses propres bans. Les nôtres reviennent ici — y compris ceux
	// posés avant ce démarrage, retrouvés dans le journal des menaces.
	if !*simule {
		if n := banneur.RechargeJournal([]string{*menaces, *menaces + ".1"}, time.Now()); n > 0 {
			log.Printf("sbx-authwatch: %d ban(s) encore actif(s) retrouvé(s) dans le journal — ré-appliqué(s) : %d",
				n, banneur.Reaffirme(ctx))
		}
		go func() {
			t := time.NewTicker(30 * time.Second)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
					banneur.Reaffirme(ctx)
				}
			}
		}()
	}

	// ── elagage periodique ─────────────────────────────────────────────────
	go func() {
		t := time.NewTicker(5 * time.Minute)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				compteur.Elague(time.Now())
				campagnes.Elague(time.Now())
			}
		}
	}()

	// CORRELATION MULTI-COUCHE (#1240). Le graphe d'acteurs ne voyait que du
	// HTTP ; authwatch lui apporte le compte visé — l'axe le plus lourd du
	// barème — et une couche differente. Voir acteur.go.
	acteur := NewActeur(*acteurSock, *acteurSecret)
	if acteur != nil {
		defer acteur.Close()
		log.Printf("authwatch: Actor Intelligence — émission vers %s (fire-and-forget)", *acteurSock)
	}

	traite(ctx, signaux, compteur, campagnes, comptes, banneur, journalMenaces, lb, *simule, acteur)
	journalMenaces.mail.Vide(journalMenaces, time.Now(), true)
	<-finMail // la redirection de messagerie est retirée avant de sortir
	log.Printf("sbx-authwatch: arrêt")
}

// traite est la boucle de decision. Isolee pour etre testable sans reseau ni
// journalctl : les tests y injectent des signaux et observent les bannissements.
func traite(ctx context.Context, signaux <-chan Signal, compteur *Compteur,
	campagnes *Campagnes, comptes *Comptes, banneur *Banneur,
	journal *JournalMenaces, lb *ListeBlanche, simule bool, acteur *Acteur) {
	for {
		select {
		case <-ctx.Done():
			return
		case sig := <-signaux:
			if lb.Contient(sig.IP) {
				// Journalise quand meme : « pourquoi cette adresse n'est-elle
				// jamais bannie ? » doit avoir une reponse dans le journal.
				journal.Inscrit(sig, "detect", 0)
				continue
			}
			// Un leurre est un signal CERTAIN : pas de compteur, pas de
			// patience — personne ne se connecte a un service inexistant.
			if strings.HasPrefix(sig.Categorie, "leurre:") {
				// #3741 : un leurre réglé « observer » journalise sans bannir.
				if modesLeurres.Observe(sig.Service) {
					journal.Inscrit(sig, "detect", 1)
					acteur.Emet(sig, false)
					continue
				}
				appliquer(ctx, sig, 1, banneur, journal, simule)
				acteur.Emet(sig, !simule) // signal certain : sanction, sauf simulation
				continue
			}
			if sig.LeurreMail != "" {
				traiteMail(ctx, sig, comptes, banneur, journal, simule, acteur)
				continue
			}
			// Tout signal retenu nourrit le graphe, sanctionné ou non : observer
			// est justement ce que fait la phase 0/1.
			acteur.Emet(sig, false)
			maintenant := time.Now()

			// COMPTE INEXISTANT : LE SIGNAL LE PLUS SUR. La box heberge une
			// boite ; les campagnes en visent d'autres, qui n'existent pas.
			// Personne ne peut se tromper de mot de passe sur une boite
			// absente — il n'y a personne a tromper. On ne tire cette
			// certitude que si une liste a EFFECTIVEMENT ete chargee.
			if comptes.Inexistant(sig.Cible) {
				sig.Severite = "high"
				sig.Detail = sig.Detail + " — compte inexistant « " + sig.Cible + " »"
				appliquer(ctx, sig, 1, banneur, journal, simule)
				continue
			}

			// CAMPAGNE AVANT COMPTEUR. Une attaque distribuee ne repasse pas
			// par la meme adresse : sur gk2, 339 sources sur 388 n'apparaissent
			// qu'une fois. Le compteur par IP ne les verrait jamais. Si le
			// COMPTE vise est deja attaque depuis plusieurs sources, la source
			// du jour participe a une action collective, et une seule tentative
			// suffit.
			if campagnes != nil {
				if sources, campagne := campagnes.Note(sig.Cible, sig.IP, maintenant); campagne {
					sig.Detail = sig.Detail + " — campagne sur « " + sig.Cible + " »"
					appliquer(ctx, sig, sources, banneur, journal, simule)
					continue
				}
			}

			total, bannir := compteur.Ajoute(sig.IP, Poids(sig.Severite), maintenant)
			if !bannir {
				journal.Inscrit(sig, "warning", total)
				continue
			}
			appliquer(ctx, sig, total, banneur, journal, simule)
		}
	}
}

// graviteAudit : gravité neutre (aucun corrélateur ne tient l'adresse pour hostile).
const graviteAudit = "audit"

// traiteMail décide d'un signal de leurre de messagerie (#3924). UN SEUL cas
// bannit : leurre réglé « bannir », liste de comptes chargée, compte lisible et
// inexistant. Tout le reste — compte réel, liste absente, compte illisible, mode
// observer — est une ligne « detect » de gravité neutre, sans compteur, sans
// campagne et sans émission vers sbx-actord.
func traiteMail(ctx context.Context, sig Signal, comptes *Comptes, banneur *Banneur,
	journal *JournalMenaces, simule bool, acteur *Acteur) {
	inexistant := comptes.Inexistant(sig.Cible)
	sig.CompteReel = comptes.Charge() && sig.Cible != "" && !inexistant
	sig.Severite = graviteAudit
	if !inexistant || !modesLeurres.BannitMail(sig.LeurreMail) {
		journal.mail.Detecte(journal, sig, time.Now())
		return
	}
	if !journal.mail.Bannit(sig, time.Now()) {
		return
	}
	sig.Severite = "high"
	sig.Detail += " — compte inexistant"
	appliquer(ctx, sig, 1, banneur, journal, simule)
	acteur.Emet(sig, !simule)
}

func appliquer(ctx context.Context, sig Signal, total int,
	banneur *Banneur, journal *JournalMenaces, simule bool) {
	if simule {
		journal.Inscrit(sig, "detect", total)
		log.Printf("sbx-authwatch: SIMULATION %s ← %s (%s)", sig.IP, sig.Categorie, sig.Detail)
		return
	}
	var err error
	if strings.HasPrefix(sig.Categorie, "leurre:") {
		// #3988 : un leurre de service bannit 24 h, 7 j à la récidive.
		_, err = banneur.BannitLeurre(ctx, sig.IP)
	} else {
		err = banneur.Bannit(ctx, sig.IP)
	}
	if errors.Is(err, ErrTableAbsente) {
		journal.Inscrit(sig, "banned", total)
		log.Printf("sbx-authwatch: BAN %s ← %s (%s, total %d) — %v", sig.IP, sig.Categorie, sig.Detail, total, err)
		return
	} else if err != nil {
		log.Printf("sbx-authwatch: bannissement refusé pour %s : %v", sig.IP, err)
		journal.Inscrit(sig, "warning", total)
		return
	}
	journal.Inscrit(sig, "banned", total)
	log.Printf("sbx-authwatch: BAN %s ← %s (%s, total %d)", sig.IP, sig.Categorie, sig.Detail, total)
}

// listeNonVide découpe une liste à virgules.
func listeNonVide(s string) (out []string) {
	for _, x := range strings.Split(s, ",") {
		if x = strings.TrimSpace(x); x != "" {
			out = append(out, x)
		}
	}
	return out
}

// analyseSources traduit « hote,mail:/chemin » en sources.
func analyseSources(spec string) ([]Source, error) {
	var out []Source
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if part == "hote" {
			out = append(out, Source{Nom: "hote"})
			continue
		}
		morceaux := strings.SplitN(part, ":", 2)
		if len(morceaux) != 2 || strings.TrimSpace(morceaux[1]) == "" {
			return nil, errSource(part)
		}
		out = append(out, Source{Nom: strings.TrimSpace(morceaux[0]),
			Repertoire: strings.TrimSpace(morceaux[1])})
	}
	// Une specification VIDE est legitime : une configuration qui ne surveille
	// que des fichiers declares (nextcloud.log) n'a aucune source journald a
	// suivre. C'est l'absence TOTALE de source, verifiee par l'appelant apres
	// fusion avec les filtres, qui serait une erreur.
	if len(out) == 0 && strings.TrimSpace(spec) != "" {
		return nil, errSource(spec)
	}
	return out, nil
}

type erreurSource string

func (e erreurSource) Error() string {
	return "source de journal invalide : " + string(e) +
		" (attendu « hote » ou « nom:/chemin/vers/journal »)"
}

func errSource(s string) error { return erreurSource(s) }

func suffixeRepertoire(s Source) string {
	if s.Fichier != "" {
		return " (fichier " + s.Fichier + ")"
	}
	if s.Repertoire == "" {
		return ""
	}
	return " (" + s.Repertoire + ")"
}
