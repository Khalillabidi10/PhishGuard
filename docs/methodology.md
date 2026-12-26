# Méthodologie scientifique de PhishGuard

## 1. Extraction des caractéristiques (`src/url_features.py`)

Toutes les caractéristiques sont calculées localement à partir de la chaîne de l'URL et de `tldextract.TLDExtract(suffix_list_urls=())` :
- **9 caractéristiques structurelles** : `url_length`, `domain_length`, `subdomain_count`, `path_length`, `query_param_count`, `dot_count`, `hyphen_count`, `digit_count`, `special_char_count`.
- **11 indicateurs de sécurité** : `has_ip_address`, `has_https`, `has_at_symbol`, `has_encoded_chars`, `encoded_char_count`, `has_suspicious_words`, `suspicious_word_count`, `has_shortener`, `has_unusual_port`, `has_excessive_subdomains`, `has_typosquatting`.

**Principe clé sur HTTPS** : `has_https` est utilisé uniquement comme variable descriptive. Un site de phishing peut parfaitement disposer d'un certificat TLS gratuit ; HTTPS n'est donc **jamais** traité comme une preuve de légitimité.

## 2. Moteur de règles (`src/rules_engine.py`)

13 règles (`R01` à `R13`) sont regroupées en 4 familles avec plafonds (`RULE_FAMILY_CAPS` dans `config/settings.py`) :
- `domaine` (plafond `40`) : IP directe (`R01`, 35 pts), typosquatting (`R02`, 35 pts), raccourcisseur (`R03`, 20 pts), sous-domaines excessifs (`R04`, 15 pts).
- `obfuscation` (plafond `40`) : symbole `@` (`R05`, 25 pts), port inhabituel (`R06`, 20 pts), encodage `%XX` multiple (`R07`, 15 pts).
- `structure` (plafond `30`) : URL > 100 car. (`R08`, 15 pts), tirets >= 4 (`R09`, 10 pts), points >= 5 ou chiffres >= 10 (`R10`, 10 pts), absence de HTTPS (`R13`, 5 pts).
- `semantique` (plafond `25`) : 1 mot-clé suspect (`R11`, 10 pts), >= 2 mots-clés suspects (`R12`, 20 pts).

Les plafonds par famille empêchent d'additionner aveuglément des signaux fortement corrélés.

## 3. Définition de la classe « Suspecte »

PhishGuard distingue strictement la **vérité terrain** de la **catégorie opérationnelle** :
- Dans le dataset d'entraînement et de test, seules deux classes fiables existent : `0` (**Légitime**) et `1` (**Malveillante**). Aucun label « Suspecte » n'est inventé.
- En production (`src/risk_scoring.py`), la classe **Suspecte** est une **catégorie opérationnelle de vigilance** définie à partir de la confiance du modèle ML ($p$) et du score du moteur de règles ($S$) :
  - **Malveillante** : $p \ge 0.75$ ou $S \ge 65$ ou ($p \ge 0.60$ et $S \ge 45$).
  - **Légitime** : $p \le 0.30$ et $S < 25$.
  - **Suspecte** : tous les cas intermédiaires (zone d'incertitude $0.30 < p < 0.75$, score modéré $25 \le S < 65$, ou désaccord entre règles et ML).

**Garde-fou** : la présence isolée d'un mot comme `login`, `secure` ou `verify` attribue 10 points (`R11`) et ne peut jamais, à elle seule, classer une URL comme malveillante.

## 4. Score de risque final (0 à 100)

- Le score des règles (`0–100`) et la probabilité ML (`0–1`) restent toujours affichés séparément.
- Le score final synthétise les deux signaux (`0.5 * score_regles + 0.5 * proba_ml * 100`, ou `score_regles` seul si le modèle ML n'est pas disponible).
- Niveaux de risque configurables (`RISK_LEVELS`) :
  - `0 – 29` : **Faible**
  - `30 – 59` : **Moyen**
  - `60 – 100` : **Élevé**
