package puits

import (
	"encoding/json"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"syscall"
)

// Relais direct restreint aux téléchargements NOMMÉS par la session (#4657). Sur gk6, le puits relayait en clair,
// depuis l'adresse de la box, toute requête GET vers tout hôte public (fq?t=…, agent/install, agent/poll?token=…) :
// un canal de commande, pas une charge. L'orchestrateur écrit AVANT le démarrage du clone
// passages/<id>/relais-autorise.json : les URL de téléchargement extraites des commandes de la session (wget, curl,
// tftp, ftp). Une requête n'est relayée que si (schéma, hôte, port, nom final du chemin SANS requête) y figure.
// Fichier absent, lien, non régulier, trop grand, illisible ou d'un autre format : RIEN n'est relayé (échec fermé).

const (
	FichierAutorise    = "relais-autorise.json"
	FormatAutorise     = "secubox-sas-banc/relais-autorise/1"
	AutoriseMax        = 64 << 10
	AutoriseEntreesMax = 64
	RaisonHorsSession  = "hors_session"
)

type urlAutorisee struct {
	Schema string `json:"schema"`
	Hote   string `json:"hote"`
	Port   int    `json:"port"`
	Nom    string `json:"nom"`
	// Chemin : chemin complet normalisé ("/" initial unique, sans requête ni fragment) ; seul ce chemin part à
	// l'amont, jamais celui que la charge demande (relecture #4657 : pas de canal par répertoire ni par requête).
	Chemin string `json:"chemin"`
}

type listeAutorisee struct {
	Format string         `json:"format"`
	URLs   []urlAutorisee `json:"urls"`
}

// nomFinal : nom final du chemin demandé, sans requête ni fragment ; "" s'il n'a pas la forme d'un nom de charge.
func nomFinal(chemin string) string {
	chemin = strings.SplitN(strings.SplitN(chemin, "?", 2)[0], "#", 2)[0]
	nom := path.Base("/" + strings.TrimLeft(chemin, "/"))
	if !nomCatalogue.MatchString(nom) || strings.Contains(nom, "..") {
		return ""
	}
	return nom
}

// lireAutorise : liste du passage, ou nil (échec fermé). Ouverte sans suivre de lien, fichier régulier, bornée.
func (p *Puits) lireAutorise(id string) []urlAutorisee {
	if id == HorsPassage || !nomCatalogue.MatchString(id) {
		return nil
	}
	d := p.dossier(id)
	if st, err := os.Lstat(d); err != nil || !st.IsDir() {
		return nil
	}
	f, err := os.OpenFile(filepath.Join(d, FichierAutorise), os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() > AutoriseMax {
		return nil
	}
	b, err := io.ReadAll(io.LimitReader(f, AutoriseMax+1))
	if err != nil || len(b) > AutoriseMax {
		return nil
	}
	var l listeAutorisee
	if json.Unmarshal(b, &l) != nil || l.Format != FormatAutorise || len(l.URLs) > AutoriseEntreesMax {
		return nil
	}
	return l.URLs
}

// cheminNormal : "/" + chemin sans "/" initiaux ; "" si le chemin porte une requête ou un fragment.
func cheminNormal(chemin string) string {
	if strings.ContainsAny(chemin, "?#") {
		return ""
	}
	return "/" + strings.TrimLeft(chemin, "/")
}

// relaisAutorise : vrai si (schéma, hôte, port, chemin COMPLET sans requête) est un téléchargement nommé par la
// session. Toute requête ou tout fragment refuse : la charge ne peut rien glisser à l'amont hors de la liste.
func (p *Puits) relaisAutorise(id, schema, hote string, port int, chemin string) bool {
	norm := cheminNormal(chemin)
	nom := nomFinal(chemin)
	hote = strings.TrimSuffix(strings.ToLower(hote), ".")
	if norm == "" || nom == "" || hote == "" {
		return false
	}
	for _, u := range p.lireAutorise(id) {
		if u.Schema == schema && strings.TrimSuffix(strings.ToLower(u.Hote), ".") == hote && u.Port == port &&
			u.Nom == nom && u.Chemin != "" && u.Chemin == norm {
			return true
		}
	}
	return false
}
