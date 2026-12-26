"""
Moteur de détection basé sur des règles expertes (indépendant du Machine Learning).

Chaque règle possède :
- Un identifiant unique (id)
- Une famille logique (domaine, obfuscation, structure, semantique)
- Une description
- Une condition évaluée sur les caractéristiques statiques
- Un niveau de gravité (Faible, Moyen, Élevé, Critique)
- Un nombre de points de risque
- Une explication pédagogique compréhensible

Pour éviter de gonfler artificiellement le score en additionnant des indicateurs
corrélés, les points sont plafonnés par famille (RULE_FAMILY_CAPS) puis bornés
entre 0 et 100.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from config.settings import DECISION_THRESHOLDS, RULE_FAMILY_CAPS
from src.url_features import extract_features


@dataclass(frozen=True)
class Rule:
    """Représente une règle de détection statique."""

    id: str
    famille: str
    description: str
    gravite: str
    points: int
    explication: str
    condition: Callable[[dict[str, int | float]], bool]


RULES: list[Rule] = [
    Rule(
        id="R01",
        famille="domaine",
        description="Adresse IP utilisée comme nom de domaine",
        gravite="Critique",
        points=35,
        explication=(
            "L'URL utilise directement une adresse IP au lieu d'un nom de domaine, "
            "une technique fréquente pour contourner les filtres et masquer l'identité."
        ),
        condition=lambda f: f["has_ip_address"] == 1,
    ),
    Rule(
        id="R02",
        famille="domaine",
        description="Indice potentiel de typosquatting ou d'usurpation de marque",
        gravite="Critique",
        points=35,
        explication=(
            "Le domaine ou le sous-domaine imite une marque connue "
            "(faute de frappe, substitution de caractères ou ajout de termes)."
        ),
        condition=lambda f: f["has_typosquatting"] == 1,
    ),
    Rule(
        id="R03",
        famille="domaine",
        description="Utilisation d'un service de raccourcissement d'URL",
        gravite="Moyen",
        points=20,
        explication=(
            "L'URL passe par un raccourcisseur connu, ce qui masque la destination "
            "réelle avant la redirection."
        ),
        condition=lambda f: f["has_shortener"] == 1,
    ),
    Rule(
        id="R04",
        famille="domaine",
        description="Nombre excessif de sous-domaines (>= 3)",
        gravite="Moyen",
        points=15,
        explication=(
            "L'URL contient au moins 3 sous-domaines, souvent utilisés pour "
            "simuler une hiérarchie officielle avant un domaine tiers."
        ),
        condition=lambda f: f["subdomain_count"] >= 3,
    ),
    Rule(
        id="R05",
        famille="obfuscation",
        description="Présence du caractère '@' dans l'URL",
        gravite="Élevé",
        points=25,
        explication=(
            "Le symbole '@' dans une URL permet de faire précéder le vrai domaine "
            "par une fausse adresse afin de tromper l'utilisateur."
        ),
        condition=lambda f: f["has_at_symbol"] == 1,
    ),
    Rule(
        id="R06",
        famille="obfuscation",
        description="Port réseau inhabituel spécifié dans l'URL",
        gravite="Élevé",
        points=20,
        explication=(
            "L'URL spécifie un port différent des ports web standards (80/443), "
            "ce qui est inhabituel pour un service grand public légitime."
        ),
        condition=lambda f: f["has_unusual_port"] == 1,
    ),
    Rule(
        id="R07",
        famille="obfuscation",
        description="Présence multiple de caractères encodés (%XX)",
        gravite="Moyen",
        points=15,
        explication=(
            "Plusieurs séquences encodées en hexadécimal (%XX) ont été détectées, "
            "ce qui peut servir à dissimuler des paramètres ou caractères suspects."
        ),
        condition=lambda f: f["encoded_char_count"] >= 2,
    ),
    Rule(
        id="R08",
        famille="structure",
        description="URL anormalement longue (> 100 caractères)",
        gravite="Moyen",
        points=15,
        explication=(
            "Une URL très longue permet souvent de noyer le véritable nom de domaine "
            "ou de transporter des jetons de suivi/hameçonnage."
        ),
        condition=lambda f: f["url_length"] > 100,
    ),
    Rule(
        id="R09",
        famille="structure",
        description="Nombre élevé de tirets (>= 4)",
        gravite="Faible",
        points=10,
        explication=(
            "L'accumulation de tirets est fréquente dans les noms de domaine "
            "générés pour imiter des services officiels."
        ),
        condition=lambda f: f["hyphen_count"] >= 4,
    ),
    Rule(
        id="R10",
        famille="structure",
        description="Densité élevée de points (>= 5) ou de chiffres (>= 10)",
        gravite="Faible",
        points=10,
        explication=(
            "Un nombre important de points ou de chiffres reflète souvent une "
            "structure complexe ou générée automatiquement."
        ),
        condition=lambda f: f["dot_count"] >= 5 or f["digit_count"] >= 10,
    ),
    Rule(
        id="R11",
        famille="semantique",
        description="Présence d'un mot-clé sensible (ex: login, verify, secure)",
        gravite="Faible",
        points=10,
        explication=(
            "L'URL contient un mot-clé lié à l'authentification ou à la sécurité. "
            "Cet indice seul est insuffisant pour conclure à une malveillance."
        ),
        condition=lambda f: f["suspicious_word_count"] == 1,
    ),
    Rule(
        id="R12",
        famille="semantique",
        description="Accumulation de mots-clés sensibles (>= 2)",
        gravite="Moyen",
        points=20,
        explication=(
            "Plusieurs termes incitatifs ou liés à l'authentification apparaissent "
            "simultanément dans l'URL, ce qui renforce le contexte suspect."
        ),
        condition=lambda f: f["suspicious_word_count"] >= 2,
    ),
    Rule(
        id="R13",
        famille="structure",
        description="Absence de protocole HTTPS",
        gravite="Faible",
        points=5,
        explication=(
            "L'URL utilise HTTP non chiffré. À noter que la présence de HTTPS "
            "n'est pas une preuve de légitimité."
        ),
        condition=lambda f: f["has_https"] == 0,
    ),
]


def classify_rules_score(score: int) -> str:
    """
    Traduit le score du moteur de règles (0-100) en classification :
    - Légitime : score < rules_low_score
    - Suspecte : rules_low_score <= score < rules_high_score
    - Malveillante : score >= rules_high_score
    """
    if score >= DECISION_THRESHOLDS["rules_high_score"]:
        return "Malveillante"
    if score >= DECISION_THRESHOLDS["rules_low_score"]:
        return "Suspecte"
    return "Légitime"


def evaluate_rules_from_features(features: dict[str, int | float]) -> dict:
    """
    Évalue toutes les règles à partir d'un dictionnaire de caractéristiques déjà extrait.
    Utile pour l'évaluation par lot sur un dataset sans re-parser les URLs.
    """
    triggered: list[dict] = []
    family_scores: dict[str, int] = {fam: 0 for fam in RULE_FAMILY_CAPS}

    for rule in RULES:
        if rule.condition(features):
            triggered.append({
                "id": rule.id,
                "famille": rule.famille,
                "description": rule.description,
                "gravite": rule.gravite,
                "points": rule.points,
                "explication": rule.explication,
            })
            family_scores[rule.famille] = family_scores.get(rule.famille, 0) + rule.points

    # Application des plafonds par famille pour limiter l'effet des corrélations
    capped_family_scores = {
        fam: min(score, RULE_FAMILY_CAPS.get(fam, score))
        for fam, score in family_scores.items()
    }

    total_score = min(100, sum(capped_family_scores.values()))
    classification = classify_rules_score(total_score)

    return {
        "score_regles": total_score,
        "classification_regles": classification,
        "regles_declenchees": triggered,
        "scores_par_famille": capped_family_scores,
        "features": features,
    }


def evaluate_rules(url: str) -> dict:
    """
    Extrait les caractéristiques d'une URL et évalue le moteur de règles.
    Lève ValueError si l'URL est invalide.
    """
    features = extract_features(url)
    return evaluate_rules_from_features(features)
