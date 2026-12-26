# Dossier de Soutenance — PhishGuard

*Mini-projet individuel ING4-SSIR-S-A (Semestre 1, 2026/2027)*

---

## 1. Le problème du phishing
Le phishing (hameçonnage) consiste à tromper un utilisateur via une URL frauduleuse imitant un service de confiance pour voler ses identifiants ou données bancaires. Les attaquants utilisent des adresses IP directes, des sous-domaines trompeurs, du typosquatting (ex. `paypa1-security.com`), des raccourcisseurs d'URL ou l'obfuscation par `@` et encodage `%XX`.

## 2. Architecture de PhishGuard
Application modulaire Python séparant la configuration (`config/settings.py`), la logique métier (`src/`), les tests (`tests/`) et l'interface Streamlit (`app.py`, `pages/`). L'analyse est **100 % statique** : aucune requête HTTP ou DNS n'est jamais envoyée vers l'URL suspecte.

## 3. Extraction des caractéristiques (`url_features.py`)
20 caractéristiques numériques sont extraites localement :
- **9 structurelles** (longueur URL, longueur domaine, sous-domaines, chemin, paramètres, points, tirets, chiffres, caractères spéciaux).
- **11 de sécurité** (IP, HTTPS, `@`, encodage `%XX`, mots suspects, raccourcisseur, port inhabituel, sous-domaines excessifs, typosquatting par distance de Levenshtein et *leetspeak*).

## 4. Définition de la classe « Suspecte »
- **Légitime** et **Malveillante** sont les deux seules classes de vérité terrain dans le dataset.
- **Suspecte** est une **catégorie opérationnelle** : elle capture les URLs situées dans la zone d'incertitude du modèle ML ($0.30 < p < 0.75$) ou présentant un désaccord entre les règles et le ML. Un mot-clé isolé (`login`) ne suffit jamais à déclarer une URL malveillante.

## 5. Le moteur de règles (`rules_engine.py`)
13 règles expertes (`R01` à `R13`) regroupées en 4 familles (`domaine`, `obfuscation`, `structure`, `semantique`) avec plafonds par famille (`RULE_FAMILY_CAPS`) pour éviter le double comptage d'indicateurs corrélés. Score borné de `0` à `100`.

## 6. Fonctionnement du Machine Learning (`model_training.py`)
Comparaison de trois algorithmes Scikit-learn sur `val.csv` :
- **Logistic Regression** (avec `StandardScaler`) : modèle linéaire interprétable.
- **Decision Tree** (profondeur limitée à 6) : règles hiérarchiques lisibles.
- **Random Forest** (200 arbres) : modèle d'ensemble robuste.
Le meilleur modèle est sélectionné sur le F1-score de validation et sauvegardé avec `joblib`.

## 7. Préparation du dataset (`preprocessing.py`)
Collecte traçable (`OpenPhish` + `Tranco`, `1 300` URLs), nettoyage documenté et **split stratifié par domaine enregistré** (`846` train / `269` val / `185` test) garantissant zéro fuite de données entre ensembles.

## 8. Comparaison Règles vs Machine Learning (`evaluation.py`)
Sur le jeu de validation (`269` URLs), le meilleur modèle sélectionné est **Random Forest** (F1-score `0.9492`, devant `Logistic Regression` `0.9447` et `Decision Tree` `0.9198`).

Sur le jeu de test indépendant (`185` URLs : `150` légitimes, `35` malveillantes, domaines disjoints), les résultats mesurés sont :

| Approche | Accuracy | Precision | Recall | F1-score | FPR | FP | FN |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Moteur de règles** | `0.8108` | `0.0000` | `0.0000` | `0.0000` | `0.0000` | `0` | `35` |
| **Random Forest (ML)** | `0.9568` | `0.8462` | `0.9429` | `0.8919` | `0.0400` | `6` | `2` |

- **Interprétation** : bien que l'accuracy des règles paraisse élevée (`81.08 %`), le moteur de règles conservateur manque les URLs de phishing modernes hébergées sur des domaines compromis en HTTPS sans marqueur évident (`FN = 35`). Le modèle **Random Forest** détecte `33` URLs malveillantes sur `35` (Recall `94.29 %`) au prix de `6` faux positifs (`FPR = 4.00 %`). C'est cette complémentarité (explicabilité des règles + capacité de généralisation du ML) qui fonde l'architecture hybride de PhishGuard.

## 9. Métriques clés à expliquer au jury
- **Faux Positif (FP)** : URL légitime déclarée malveillante (bloque l'utilisateur à tort).
- **Faux Négatif (FN)** : URL malveillante déclarée légitime (danger critique : l'utilisateur est exposé).
- **Precision** : $\frac{\text{TP}}{\text{TP} + \text{FP}}$ — fiabilité des alertes.
- **Recall (Rappel)** : $\frac{\text{TP}}{\text{TP} + \text{FN}}$ — capacité à détecter un maximum de menaces.
- **F1-score** : moyenne harmonique de la précision et du rappel.
- **FPR** : $\frac{\text{FP}}{\text{FP} + \text{TN}}$ — proportion de sites légitimes bloqués par erreur.

## 10. Limites et améliorations possibles
- **Limites** : analyse uniquement lexicale (pas d'inspection HTML/DOM, ni d'âge WHOIS, ni de certificat TLS) ; biais des URLs racine Tranco.
- **Améliorations** : enrichir le dataset avec des URLs légitimes profondes, ajouter une analyse WHOIS/TLS optionnelle en environnement sandboxé, calibrer les probabilités (`CalibratedClassifierCV`).

---

## Exemples d'URLs de test synthétiques (pour la démonstration)

| URL synthétique | Résultat attendu | Pourquoi |
| :--- | :--- | :--- |
| `https://www.univ-paris.fr/formations` | **Légitime** (`0/100`) | Domaine propre, aucune règle déclenchée |
| `https://www.example.com/login` | **Légitime** (`10/100`) | Mot-clé unique `login` insuffisant |
| `http://bit.ly/3xYzAbC` | **Suspecte** (`25/100`) | Raccourcisseur masquant la destination + HTTP |
| `http://192.168.1.45:8080/secure/login/verify/paypal.com/@redirect%20%2F` | **Malveillante** (`100/100`) | IP + port inhabituel + `@` + typosquatting + mots suspects |
| `javascript:alert(1)` | **Rejetée** | Schéma dangereux bloqué à la validation |

## Scénario de démonstration en 4 étapes
1. **Accueil** : montrer les compteurs globaux et rappeler l'analyse 100 % hors-ligne.
2. **Analyse URL** : tester successivement les 4 URLs du tableau ci-dessus, montrer la neutralisation `hxxp://`, la jauge et les règles expliquées.
3. **Comparaison** : présenter les métriques sur le jeu de test indépendant et expliquer pourquoi l'Accuracy seule est trompeuse.
4. **Historique & Rapports** : filtrer une analyse dans l'historique SQLite puis exporter le rapport PDF ReportLab.

## Questions probables du jury et réponses simples

1. **Pourquoi ne pas ouvrir l'URL pour analyser le HTML ?**  
   *Réponse* : Ouvrir une URL inconnue expose le poste à des exploits navigateur, du tracking ou du téléchargement de malware, et révèle l'adresse IP de l'analyste. Une analyse statique garantit la sécurité.
2. **Pourquoi ne pas considérer HTTPS comme sûr ?**  
   *Réponse* : HTTPS chiffre uniquement le transport entre le client et le serveur ; il est aujourd'hui gratuit (Let's Encrypt) et utilisé par la majorité des sites de phishing.
3. **Comment évitez-vous le data leakage ?**  
   *Réponse* : En regroupant les URLs par domaine enregistré avant le découpage Train/Validation/Test : un même domaine n'apparaît jamais dans deux ensembles différents.
4. **Quelle différence entre score de règles et probabilité ML ?**  
   *Réponse* : Le score de règles (`0–100`) est une somme plafonnée de critères experts explicables ; la probabilité ML (`0–1`) est une estimation statistique issue des données d'entraînement. Les deux sont affichés séparément.
5. **Pourquoi la classe « Suspecte » n'est-elle pas dans la matrice de confusion ?**  
   *Réponse* : Parce que les datasets publics ne fournissent que deux vérités terrain (légitime et malveillante). « Suspecte » est une catégorie opérationnelle de prudence.
