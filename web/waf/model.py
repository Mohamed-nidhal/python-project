"""WAF : n-grammes de caractères (TF-IDF) et régression logistique."""

import re
from functools import lru_cache
from urllib.parse import unquote_plus, urlsplit

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import confusion_matrix
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.pipeline import make_pipeline

from .dataset import load_rows

THRESHOLD = 0.5


def normalize(method, url, body=""):
    """Texte analysé : chemin, paramètres et corps, décodés et en minuscules."""
    parts = urlsplit(url)
    text = f"{parts.path}?{parts.query}" if parts.query else parts.path
    if body:
        text += " " + body
    for _ in range(3):              # défait le double encodage
        decoded = unquote_plus(text)
        if decoded == text:
            break
        text = decoded
    return re.sub(r"\s\s+", " ", f"{method} {text}".lower())


def make_model():
    return make_pipeline(
        TfidfVectorizer(analyzer="char", ngram_range=(1, 4), min_df=2,
                        sublinear_tf=True),
        LogisticRegression(C=10, max_iter=2000, class_weight="balanced"),
    )


def evaluate(texts, labels, groups, folds=5):
    """Validation croisée par groupes : une charge testée n'est jamais apprise."""
    predictions = [0] * len(texts)
    splitter = StratifiedGroupKFold(folds, shuffle=True, random_state=18)
    for train, test in splitter.split(texts, labels, groups):
        model = make_model().fit([texts[i] for i in train],
                                 [labels[i] for i in train])
        scores = model.predict_proba([texts[i] for i in test])[:, 1]
        for index, score in zip(test, scores):
            predictions[index] = int(score >= THRESHOLD)
    tn, fp, fn, tp = confusion_matrix(labels, predictions).ravel().tolist()
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    return {
        "tn": tn, "fp": fp, "fn": fn, "tp": tp,
        "size": len(texts),
        "accuracy": (tp + tn) / len(texts),
        "precision": precision,
        "block_rate": recall,
        "false_alarm_rate": fp / (fp + tn) if fp + tn else 0.0,
        "f1": (2 * precision * recall / (precision + recall)
               if precision + recall else 0.0),
    }


class Waf:
    def __init__(self, rows=None, threshold=THRESHOLD):
        rows = rows or load_rows()
        texts = [normalize(r["methode"], r["url"], r["corps"]) for r in rows]
        labels = [int(r["label"]) for r in rows]
        self.threshold = threshold
        self.metrics = evaluate(texts, labels, [r["groupe"] for r in rows])
        self.model = make_model().fit(texts, labels)

    def score(self, method, url, body=""):
        """Probabilité (0 à 1) que la requête soit malveillante."""
        text = normalize(method, url, body)
        return float(self.model.predict_proba([text])[0, 1])


    def explain(self, method, url, body=""):
        """Découpe la requête en morceaux (texte, niveau de suspicion 0 à 2).

        La régression logistique est linéaire : chaque n-gramme ajoute
        « poids TF-IDF × coefficient » au score. Cette contribution est
        répartie sur les caractères du n-gramme.
        """
        text = normalize(method, url, body)
        vectorizer, classifier = self.model[0], self.model[-1]
        row = vectorizer.transform([text])
        weights = dict(zip(row.indices, row.data * classifier.coef_[0][row.indices]))
        low, high = vectorizer.ngram_range
        heat = [0.0] * len(text)
        counts = {}
        spans = []
        for size in range(low, high + 1):
            for start in range(len(text) - size + 1):
                index = vectorizer.vocabulary_.get(text[start:start + size])
                if index is not None:
                    spans.append((start, size, index))
                    counts[index] = counts.get(index, 0) + 1
        for start, size, index in spans:
            share = weights.get(index, 0.0) / counts[index] / size
            for position in range(start, start + size):
                heat[position] += share
        # La méthode (« GET  ») n'est pas surlignée.
        begin = len(method) + 1
        peak = max(heat[begin:], default=0.0)
        segments = []
        for char, value in zip(text[begin:], heat[begin:]):
            level = 0
            if peak > 0 and value > 0.3 * peak:
                level = 2 if value > 0.65 * peak else 1
            if segments and segments[-1][1] == level:
                segments[-1][0] += char
            else:
                segments.append([char, level])
        return segments


@lru_cache(maxsize=1)
def get_waf():
    """Modèle entraîné une seule fois par processus."""
    return Waf()
