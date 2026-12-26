"""
Configuration centralisée de l'application PhishGuard.

Ce module regroupe :
- Les chemins vers les répertoires de données, modèles et base SQLite.
- Les limites de validation des URLs en entrée.
- Les listes de référence pour l'extraction de caractéristiques (mots suspects,
  raccourcisseurs, marques ciblées, ports standards).
- Les seuils de décision pour le moteur de règles, le Machine Learning et
  le score de risque final (0 à 100).
"""

from pathlib import Path

# ==============================================================================
# 1. CHEMINS DU PROJET
# ==============================================================================
BASE_DIR: Path = Path(__file__).resolve().parent.parent
DATA_DIR: Path = BASE_DIR / "data"
DATA_RAW_DIR: Path = DATA_DIR / "raw"
DATA_PROCESSED_DIR: Path = DATA_DIR / "processed"
MODELS_DIR: Path = BASE_DIR / "models"
DOCS_DIR: Path = BASE_DIR / "docs"

MODEL_PATH: Path = MODELS_DIR / "phishing_model.pkl"
EVALUATION_RESULTS_PATH: Path = DATA_PROCESSED_DIR / "evaluation_results.json"
DB_PATH: Path = DATA_DIR / "phishguard.db"

# ==============================================================================
# 2. VALIDATION ET SÉCURITÉ DES URLs
# ==============================================================================
MAX_URL_LENGTH: int = 2048
ALLOWED_SCHEMES: tuple[str, ...] = ("http", "https")
DANGEROUS_SCHEMES: tuple[str, ...] = ("javascript", "data", "vbscript", "file")

# ==============================================================================
# 3. PARAMÈTRES D'EXTRACTION DE CARACTÉRISTIQUES (FEATURE ENGINEERING)
# ==============================================================================
SUSPICIOUS_KEYWORDS: tuple[str, ...] = (
    "login",
    "signin",
    "verify",
    "verification",
    "secure",
    "security",
    "account",
    "update",
    "confirm",
    "banking",
    "password",
    "credential",
    "wallet",
    "billing",
    "suspend",
    "locked",
    "unlock",
    "webscr",
    "paypal",
    "invoice",
)

URL_SHORTENERS: tuple[str, ...] = (
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "adf.ly",
    "cutt.ly",
    "rb.gy",
    "shorturl.at",
    "tiny.cc",
    "rebrand.ly",
)

STANDARD_PORTS: tuple[int, ...] = (80, 443)

# Marques fréquemment ciblées par typosquatting (comparaison locale uniquement)
TARGET_BRANDS: tuple[str, ...] = (
    "paypal",
    "google",
    "microsoft",
    "apple",
    "amazon",
    "facebook",
    "instagram",
    "netflix",
    "linkedin",
    "github",
    "orange",
    "laposte",
    "impots",
    "ameli",
    "bnpparibas",
    "creditagricole",
    "societegenerale",
)

# ==============================================================================
# 4. SEUILS DU MOTEUR DE RÈGLES ET DU SCORING DE RISQUE
# ==============================================================================
# Plafonds par famille de règles pour éviter d'additionner aveuglément
# des indicateurs fortement corrélés.
RULE_FAMILY_CAPS: dict[str, int] = {
    "structure": 30,
    "obfuscation": 40,
    "domaine": 40,
    "semantique": 25,
}

# Seuils de la classe opérationnelle "Suspecte" et "Malveillante"
# Note : la classe "Suspecte" est une catégorie opérationnelle de décision
# et non une vérité terrain issue du dataset.
DECISION_THRESHOLDS: dict[str, float] = {
    "ml_high_confidence": 0.75,
    "ml_low_confidence": 0.30,
    "ml_moderate_confidence": 0.60,
    "rules_high_score": 65.0,
    "rules_moderate_score": 45.0,
    "rules_low_score": 25.0,
}

# Niveaux de risque (score final de 0 à 100)
RISK_LEVELS: dict[str, tuple[int, int]] = {
    "Faible": (0, 29),
    "Moyen": (30, 59),
    "Élevé": (60, 100),
}

# Paramètres reproductibles pour le Machine Learning
RANDOM_STATE: int = 42
TEST_SIZE: float = 0.15
VAL_SIZE: float = 0.15
