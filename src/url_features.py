"""
Module d'extraction statique des caractéristiques (Feature Engineering) d'une URL.

Ce module fonctionne entièrement hors-ligne : aucune requête HTTP, aucune
résolution DNS et aucune ouverture de page ne sont effectuées.
"""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import parse_qs, urlparse

import tldextract

from config.settings import (
    ALLOWED_SCHEMES,
    DANGEROUS_SCHEMES,
    MAX_URL_LENGTH,
    STANDARD_PORTS,
    SUSPICIOUS_KEYWORDS,
    TARGET_BRANDS,
    URL_SHORTENERS,
)

# Extracteur TLD strictement hors-ligne (utilise uniquement le snapshot intégré)
_TLD_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=())

# Expressions régulières précompilées
_ENCODED_CHAR_RE = re.compile(r"%[0-9a-fA-F]{2}")
_CONTROL_OR_SPACE_RE = re.compile(r"[\s\x00-\x1f\x7f]")
_SPECIAL_CHARS = set("@?&=_%!~$+,;*()[]{}#")

# Table de correspondance leetspeak pour la détection de typosquatting
_LEET_MAP = str.maketrans({
    "0": "o",
    "1": "l",
    "3": "e",
    "4": "a",
    "5": "s",
    "7": "t",
    "@": "a",
    "$": "s",
})

# Liste ordonnée des caractéristiques numériques utilisées par le modèle ML
FEATURE_COLUMNS: list[str] = [
    # Structure
    "url_length",
    "domain_length",
    "subdomain_count",
    "path_length",
    "query_param_count",
    "dot_count",
    "hyphen_count",
    "digit_count",
    "special_char_count",
    # Indicateurs de sécurité
    "has_ip_address",
    "has_https",
    "has_at_symbol",
    "has_encoded_chars",
    "encoded_char_count",
    "has_suspicious_words",
    "suspicious_word_count",
    "has_shortener",
    "has_unusual_port",
    "has_excessive_subdomains",
    "has_typosquatting",
]


def defang_url(url: str) -> str:
    """
    Neutralise une URL pour empêcher tout clic accidentel dans l'interface
    ou les rapports exportés (ex. http://a.b -> hxxp://a[.]b).
    """
    if not isinstance(url, str):
        return ""
    neutralized = re.sub(r"^https://", "hxxps://", url.strip(), flags=re.IGNORECASE)
    neutralized = re.sub(r"^http://", "hxxp://", neutralized, flags=re.IGNORECASE)
    return neutralized.replace(".", "[.]")


def normalize_url_for_parsing(url: str) -> str:
    """
    Prépare une URL pour l'analyse syntaxique avec urlparse.
    Si aucun schéma n'est présent, préfixe temporairement par 'http://'.
    """
    cleaned = url.strip()
    if "://" not in cleaned:
        return f"http://{cleaned}"
    return cleaned


def validate_url(url: str) -> tuple[bool, str]:
    """
    Valide la syntaxe et la sûreté d'une URL en entrée avant toute analyse.

    Retourne:
        (True, "") si l'URL est valide, sinon (False, message_erreur).
    """
    if not isinstance(url, str):
        return False, "L'URL doit être une chaîne de caractères."

    cleaned = url.strip()
    if not cleaned:
        return False, "L'URL ne peut pas être vide."

    if len(cleaned) > MAX_URL_LENGTH:
        return False, f"L'URL dépasse la taille maximale autorisée ({MAX_URL_LENGTH} caractères)."

    if _CONTROL_OR_SPACE_RE.search(cleaned):
        return False, "L'URL contient des espaces ou des caractères de contrôle invalides."

    lowered = cleaned.lower()
    for scheme in DANGEROUS_SCHEMES:
        if lowered.startswith(f"{scheme}:"):
            return False, f"Schéma dangereux interdit : '{scheme}:'."

    normalized = normalize_url_for_parsing(cleaned)
    try:
        parsed = urlparse(normalized)
    except ValueError as exc:
        return False, f"URL syntaxiquement invalide : {exc}"

    if parsed.scheme.lower() not in ALLOWED_SCHEMES:
        return False, f"Schéma non supporté : '{parsed.scheme}'. Utilisez http ou https."

    try:
        hostname = parsed.hostname
    except ValueError:
        return False, "Nom d'hôte ou port invalide dans l'URL."

    if not hostname:
        return False, "Aucun nom de domaine ou adresse IP détecté dans l'URL."

    return True, ""


def _levenshtein_distance(s1: str, s2: str) -> int:
    """Calcule la distance d'édition de Levenshtein entre deux chaînes."""
    if len(s1) < len(s2):
        return _levenshtein_distance(s2, s1)
    if not s2:
        return len(s1)

    previous_row = list(range(len(s2) + 1))
    for i, c1 in enumerate(s1):
        current_row = [i + 1]
        for j, c2 in enumerate(s2):
            insertions = previous_row[j + 1] + 1
            deletions = current_row[j] + 1
            substitutions = previous_row[j] + (c1 != c2)
            current_row.append(min(insertions, deletions, substitutions))
        previous_row = current_row
    return previous_row[-1]


def _is_ip_address(hostname: str) -> bool:
    """Vérifie si le nom d'hôte est une adresse IPv4 ou IPv6."""
    if not hostname:
        return False
    cleaned_host = hostname.strip("[]")
    try:
        ipaddress.ip_address(cleaned_host)
        return True
    except ValueError:
        return False


def _detect_typosquatting(domain: str, subdomain: str) -> bool:
    """
    Détecte de manière statique des indices potentiels de typosquatting :
    1. Marque connue usurpée dans le sous-domaine alors que le domaine principal
       n'est pas cette marque (ex: paypal.com.evil-site.xyz).
    2. Domaine principal proche d'une marque connue (distance de Levenshtein <= 2
       après normalisation leetspeak, ou marque incluse avec préfixe/suffixe).
    """
    if not domain:
        return False

    domain_lower = domain.lower()
    normalized_domain = domain_lower.translate(_LEET_MAP)
    subdomain_lower = subdomain.lower()
    normalized_subdomain = subdomain_lower.translate(_LEET_MAP)

    for brand in TARGET_BRANDS:
        # Cas 1 : nom de marque (ou variante leetspeak) dans le sous-domaine
        # alors que le domaine principal n'est pas cette marque
        if (brand in subdomain_lower or brand in normalized_subdomain) and domain_lower != brand:
            return True

        # Si le domaine principal est exactement la marque, ce n'est pas du typosquatting
        if domain_lower == brand:
            continue

        # Cas 2 : marque contenue dans un domaine composite (ex: paypal-security, paypa1-security)
        if brand in domain_lower or brand in normalized_domain:
            return True

        # Cas 3 : imitation visuelle (leetspeak) ou faute de frappe (Levenshtein <= 2)
        if len(brand) >= 5 and _levenshtein_distance(normalized_domain, brand) <= 2:
            if abs(len(normalized_domain) - len(brand)) <= 2:
                return True

    return False


def extract_features(url: str) -> dict[str, int | float]:
    """
    Extrait les caractéristiques structurelles et les indicateurs de sécurité
    d'une URL de manière 100 % statique.

    Lève ValueError si l'URL est invalide.
    """
    is_valid, error_msg = validate_url(url)
    if not is_valid:
        raise ValueError(error_msg)

    cleaned = url.strip()
    normalized = normalize_url_for_parsing(cleaned)
    parsed = urlparse(normalized)
    hostname = (parsed.hostname or "").lower()

    # Extraction domaine / sous-domaine / TLD sans appel réseau
    ext = _TLD_EXTRACTOR(hostname)
    subdomains = [part for part in ext.subdomain.split(".") if part]
    subdomain_count = len(subdomains)
    registered_domain = ext.top_domain_under_public_suffix.lower()

    # Caractéristiques structurelles
    url_length = len(cleaned)
    domain_length = len(hostname)
    path_length = len(parsed.path or "")
    query_param_count = len(parse_qs(parsed.query, keep_blank_values=True)) if parsed.query else 0
    dot_count = cleaned.count(".")
    hyphen_count = cleaned.count("-")
    digit_count = sum(1 for c in cleaned if c.isdigit())
    special_char_count = sum(1 for c in cleaned if c in _SPECIAL_CHARS)

    # Indicateurs de sécurité
    has_ip_address = int(_is_ip_address(hostname))
    has_https = int(parsed.scheme.lower() == "https" and cleaned.lower().startswith("https://"))
    has_at_symbol = int("@" in cleaned)

    encoded_matches = _ENCODED_CHAR_RE.findall(cleaned)
    encoded_char_count = len(encoded_matches)
    has_encoded_chars = int(encoded_char_count > 0)

    lowered_url = cleaned.lower()
    suspicious_word_count = sum(1 for kw in SUSPICIOUS_KEYWORDS if kw in lowered_url)
    has_suspicious_words = int(suspicious_word_count > 0)

    has_shortener = int(hostname in URL_SHORTENERS or registered_domain in URL_SHORTENERS)

    try:
        port = parsed.port
    except ValueError:
        port = None
    has_unusual_port = int(port is not None and port not in STANDARD_PORTS)

    has_excessive_subdomains = int(subdomain_count >= 3)
    has_typosquatting = int(_detect_typosquatting(ext.domain, ext.subdomain))

    return {
        "url_length": url_length,
        "domain_length": domain_length,
        "subdomain_count": subdomain_count,
        "path_length": path_length,
        "query_param_count": query_param_count,
        "dot_count": dot_count,
        "hyphen_count": hyphen_count,
        "digit_count": digit_count,
        "special_char_count": special_char_count,
        "has_ip_address": has_ip_address,
        "has_https": has_https,
        "has_at_symbol": has_at_symbol,
        "has_encoded_chars": has_encoded_chars,
        "encoded_char_count": encoded_char_count,
        "has_suspicious_words": has_suspicious_words,
        "suspicious_word_count": suspicious_word_count,
        "has_shortener": has_shortener,
        "has_unusual_port": has_unusual_port,
        "has_excessive_subdomains": has_excessive_subdomains,
        "has_typosquatting": has_typosquatting,
    }


def extract_features_vector(url: str) -> list[int | float]:
    """Retourne les caractéristiques sous forme de vecteur ordonné selon FEATURE_COLUMNS."""
    features = extract_features(url)
    return [features[col] for col in FEATURE_COLUMNS]
