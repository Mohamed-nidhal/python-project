"""Jeu de charges contrôlé. Aucune charge ne modifie de données.

Ces chaînes exactes sont exclues du jeu d'entraînement du WAF afin que
l'évaluation croisée porte sur des requêtes jamais vues par le modèle.
"""

# SQLi par message d'erreur : un simple guillemet casse la requête.
SQLI_ERROR = ["'", '"', "1'"]

# SQLi booléenne : (condition vraie, condition fausse), lecture seule.
SQLI_BOOLEAN = [
    ("1' OR '1'='1", "1' AND '1'='2"),
    ("1' OR '1'='1' -- -", "1' AND '1'='2' -- -"),
    ("1 OR 1=1", "1 AND 1=2"),
]

# XSS réfléchi : marqueurs inoffensifs, aucun code n'est exécuté.
# {m} est remplacé par un identifiant aléatoire.
XSS_MARKERS = [
    "<p18x{m}>",
    '"><p18x{m}>',
    "'><p18x{m} data-p18=1>",
    "<script>/*p18x{m}*/</script>",
]
