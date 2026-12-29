<p align="center">
  <a href="https://ag.tavardt.com/fr/">
    <img src="https://ag.tavardt.com/assets/img/tavardt-banner.png" alt="TAVARDT" width="1024" />
  </a>
</p>

# Auditeur d’En-têtes HTTP & ANSSI RGS & RGPD Art. 32

[![CI](https://github.com/TAVARDT-France/analyse-en-tetes-securite-anssi/actions/workflows/ci.yml/badge.svg)](https://github.com/TAVARDT-France/analyse-en-tetes-securite-anssi/actions/workflows/ci.yml)
[![TAVARDT Diagnostic Web](https://img.shields.io/badge/TAVARDT-Diagnostic%20Web-1e00ff.svg)](https://tools.tavardt.com/fr/analyse-en-tetes-securite/)
[![Python 3.8+](https://img.shields.io/badge/Python-3.8%2B-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

Référentiel Général de Sécurité (RGS / ANSSI) et Article 32 du RGPD pour le durcissement HTTP en France

***

## 1. Périmètre Technique et Réglementaire

* **Strict-Transport-Security (HSTS)** (`max-age >= 15552000s`)
* **Content-Security-Policy (CSP)**
* **Protection Anti-Clickjacking (X-Frame-Options / frame-ancestors)**
* **X-Content-Type-Options (nosniff)**
* **Referrer-Policy**
* **Permissions-Policy**
* **Masquage de Version Serveur (Server / X-Powered-By)**

***

## 2. Démarrage Rapide (CLI Sans Dépendance)

```bash
python scanner.py https://ag.tavardt.com/fr/
python scanner.py https://ag.tavardt.com/fr/ --markdown --strict
```

```text
==============================================================
  TAVARDT : Auditeur HTTP Sécurité & ANSSI RGS & RGPD Art. 32
==============================================================
  Cible: https://ag.tavardt.com/fr/
  Score:  [####################] 100/100 (Note A+)
  Statut: CONFORME (>= 80)
==============================================================
```

***

## 3. Automatisation GitHub Actions (CI/CD)

```yaml
name: HTTP Security Audit
on: [push, pull_request]

jobs:
  http-security:
    runs-on: ubuntu-latest
    steps:
      - uses: TAVARDT-France/analyse-en-tetes-securite-anssi@v1
        with:
          target: https://ag.tavardt.com/fr/
          strict: "true"
          format: "markdown"
```

***

## 4. Tests Automatisés

```bash
python -m unittest discover -s tests -p "test_*.py" -v
```

***

## 5. Foire Aux Questions (FAQ Juridique & Technique)

### 1. Quel est le lien entre ces en-têtes HTTP, l’ANSSI et l’article 32 du RGPD ?

L’article 32 du RGPD impose des mesures techniques de sécurité adaptées au risque. Les recommandations de l’ANSSI préconisent HSTS, CSP, `nosniff` et le masquage des bannières serveur.

### 2. Pourquoi l’exposition de `Server` ou `X-Powered-By` est-elle pénalisée ?

Afficher la version exacte d’un serveur ou d’un runtime facilite l’énumération automatisée des CVE exploitables.

### 3. `CSP frame-ancestors` remplace-t-il `X-Frame-Options` ?

Oui. L’auditeur valide l’une ou l’autre directive pour la protection contre le clickjacking.

### 4. Quelle valeur `max-age` minimale est attendue pour HSTS ?

Un minimum de `15552000` secondes (6 mois), avec `31536000` (1 an) recommandé.

### 5. Comment bloquer un déploiement non conforme dans GitHub Actions ?

Activez `strict: "true"` sur la GitHub Action afin d’échouer automatiquement si le score est inférieur à 80/100.

***

## Liens Utiles

* **Analyseur Web Gratuit:** https://tools.tavardt.com/fr/analyse-en-tetes-securite/
* **Portail Entreprise:** https://ag.tavardt.com/fr/
* **Contact Technique:** https://ag.tavardt.com/fr/contact/

***

## Licence

Distribué sous licence MIT. Voir [LICENSE](LICENSE).

© 2026 TAVARDT.
