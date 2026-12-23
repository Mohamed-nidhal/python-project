# WebScan Lab : scanner de vulnérabilités web et pare-feu IA (P18)

Scanner pédagogique avec interface web et ligne de commande, rapport HTML et
pare-feu applicatif par apprentissage automatique.

**Cadre éthique** : à utiliser uniquement sur DVWA, OWASP Juice Shop ou une
cible couverte par une autorisation écrite.

## Installation (Python 3.11 ou plus, Linux ou Windows)

```bash
cd web
python -m venv venv
source venv/bin/activate        # Windows : venv\Scripts\activate
pip install -r requirements.txt
```

## Démonstration rapide (sans DVWA)

```bash
python lab/mini_lab.py          # terminal 1 : application vulnérable locale
python app.py                   # terminal 2 : http://127.0.0.1:5000
```

Scanner `http://127.0.0.1:8080/`.

Sans second terminal : le bouton « Essayer en un clic » démarre lui-même le
site d’entraînement.

## Pare-feu en action

La page « Démonstration » attaque le site d’entraînement sans puis avec le
pare-feu. Pour placer le pare-feu devant une autre application de laboratoire :

```bash
python -m waf.proxy --cible http://127.0.0.1:8080 --port 8081
```

Le relais écoute sur 127.0.0.1 et sert la racine de la cible (pour DVWA :
`http://127.0.0.1:8081/dvwa/`). La page « Tester le pare-feu » surligne les
passages qui ont pesé dans chaque décision.

## Ligne de commande

```bash
python cli.py --help
python cli.py --url http://127.0.0.1:8080/ --rapport rapport.html
python cli.py --url http://192.168.56.101/dvwa/ --dvwa-login --max-requetes 600
python cli.py --url http://example.com          # refusé, aucune requête envoyée
```

## WAF

```bash
python train_waf.py             # régénère le jeu de données et évalue le modèle
```

- Jeu étiqueté : `data/requetes_etiquetees.csv` (généré par `waf/dataset.py`).
- Modèle : TF-IDF de n-grammes de caractères (1 à 4) et régression logistique.
- Évaluation : validation croisée par groupes (une charge testée n’est jamais
  apprise), matrice de confusion, taux de blocage, fausses alertes.
- Évaluation croisée : le rapport classe les requêtes réellement envoyées par
  le scanner. Ses chaînes exactes sont exclues de l’entraînement.

## Tests

```bash
python -m pytest
```

## Correspondance avec le cahier des charges

| Besoin | Fichier |
|---|---|
| BF1 exploration | `scanner/filters/crawler.py` |
| BF2 injection SQL | `scanner/filters/sqli.py` |
| BF3 XSS réfléchi | `scanner/filters/xss.py` |
| BF4 en-têtes et cookies | `scanner/filters/headers.py` |
| BF5 WAF IA | `waf/`, `train_waf.py` |
| BF6 rapport et évaluation croisée | `scanner/report.py`, `scanner/filters/waf.py` |
| Sécurité (périmètre) | `scanner/target.py`, `scanner/client.py` |
| Performance (quota, délai) | `scanner/client.py` |

## Précautions

- Seuls `localhost`, les IP privées et les hôtes de `config.py` sont acceptés ;
  les redirections hors de la cible ne sont pas suivies.
- Les formulaires POST ne sont testés que sur demande ; ceux qui contiennent un
  mot de passe ou un fichier ne le sont jamais.
- Les pages de déconnexion, réinitialisation ou CSRF ne sont pas visitées.

## Limites

- Les constats sont des indices à confirmer manuellement.
- L’exploration lit le HTML et n’exécute pas JavaScript : sur Juice Shop
  (application Angular), il faut donner directement une URL d’API, par exemple
  `http://localhost:3000/rest/products/search?q=a`.
- Le jeu de données du WAF est synthétique. Les familles « balises inconnues »
  et « guillemets isolés » ont été ajoutées après avoir observé les requêtes
  manquées : l’évaluation croisée n’est donc pas totalement aveugle.
