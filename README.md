# devis — Pipeline DevSecOps

MVP de sécurisation de la chaîne de livraison d'une application web de devis en ligne : contrôles automatiques à chaque push et pull request, SBOM et preuves d'audit (ISO/IEC 27001, DORA).


## 1. Schéma du pipeline

```mermaid
flowchart TD
    A[push / pull request] --> B[Build de l'image Docker]
    B --> C[Gitleaks : secrets et historique Git]
    C --> D[Trivy : vulnérabilités de l'image]
    D --> E[Syft : SBOM CycloneDX]
    E --> F[Grype : analyse du SBOM]
    F --> G{gate.py : règles de blocage}
    G -- échec --> X[Pipeline en échec]
    G -- succès, main --> H[GHCR + signature Cosign]
    G -- succès, main --> I[kind + Kyverno]
    B -. preuves, même en cas d'échec .-> J[Artefacts, S3, GitHub Pages]
    A --> S[SAST : Semgrep, Hadolint, Trivy config]
```

Workflow : `.github/workflows/devsecops.yml`.

## 2. Règles de blocage et justification

| Contrôle | Outil | Règle | Justification |
|---|---|---|---|
| Secrets | Gitleaks | **Bloquant** : tout secret détecté | Un secret poussé doit être considéré comme compromis : il faut le révoquer, le supprimer du code ne suffit pas. |
| Vulnérabilités de l'image | Trivy | **Bloquant** : critique avec correctif disponible | Le risque est élevé et une action immédiate est possible. |
| Inventaire | Syft | SBOM à chaque build, conservé | Savoir ce que contient chaque version livrée. |
| Vulnérabilités des composants | Grype | Informatif | Second regard sur le SBOM, sans bloquer deux fois sur le même sujet. |

Les analyses SAST (Semgrep, Hadolint, Trivy config) sont informatives : leurs résultats sont à trier avant d'envisager un blocage.

## 3. Correspondance ISO 27001 / DORA

| Contrôle | ISO 27001:2022 (annexe A) | DORA | Preuve |
|---|---|---|---|
| Vulnérabilités de l'image (Trivy) | A.8.8 Gestion des vulnérabilités techniques | Art. 25 : tests des outils et systèmes de TIC | Rapport Trivy de chaque exécution |
| Détection de secrets (Gitleaks) | A.5.17 Informations d'authentification ; A.8.4 Accès au code source | Art. 9 : protection et prévention | Rapport Gitleaks |
| SBOM (Syft) | A.5.9 Inventaire des actifs ; A.5.21 Chaîne d'approvisionnement TIC | Art. 8 : identification | `sbom.cdx.json` |
| Analyse du SBOM (Grype) | A.8.8 Gestion des vulnérabilités techniques | Art. 25 : tests | Rapport Grype |
| SAST (Semgrep, Hadolint) | A.8.28 Codage sécurisé ; A.8.29 Tests de sécurité | Art. 25 : tests (analyse du code source) | Artefact `static-*` |
| Signature et attestation (Cosign) | A.8.24 Cryptographie ; A.8.32 Gestion des changements | Art. 9 : intégrité et authenticité | Signature vérifiable sur GHCR |
| Politique non-root (Kyverno) | A.8.9 Gestion des configurations | Art. 9 : protection et prévention | Journal du job `kubernetes` |
| Conservation des preuves | A.5.33 Protection des enregistrements | Art. 6 : cadre de gestion du risque TIC (auditabilité) | Artefacts et `SHA256SUMS` |

Ce tableau montre comment les contrôles **contribuent** aux exigences ; il ne démontre pas à lui seul la conformité. Points à discuter : le SBOM peut aussi se rattacher à l'art. 28 (risque lié aux tiers), et la conservation des preuves à A.5.28 (collecte de preuves).

## 4. Lancer l'application et le pipeline

### Application

Prérequis : Docker.

```bash
docker build -t devis:ci . && docker run --rm -p 8000:8000 devis:ci
curl http://localhost:8000/health
```


### Pipeline

- **Sur GitHub :** automatique à chaque push et pull request, ou **Actions → DevSecOps → Run workflow**.
- **En local (Linux, Python 3.12) :**

```bash
pip install -r requirements.txt
scripts/install_tools.sh gitleaks trivy syft grype
docker build --pull -t devis:ci .
scripts/scan.sh devis:ci
python3 scripts/gate.py
```

### Configuration facultative (Settings → Secrets and variables → Actions)

| Nom | Type | Usage |
|---|---|---|
| `S3_BUCKET` | Variable | Active l'archivage des preuves |
| `S3_ENDPOINT` | Variable | Stockage compatible S3 |
| `AWS_ROLE_ARN` | Variable | Rôle AWS assumé par OIDC |
| `S3_ACCESS_KEY_ID`, `S3_SECRET_ACCESS_KEY` | Secrets | Si OIDC n'est pas utilisé |
| `ENABLE_PAGES` | Variable | `true` pour le tableau de bord (source Pages : GitHub Actions) |

### Preuves d'audit

Les rapports sont publiés dans les artefacts `evidence-*` et `static-*` (90 jours), même en cas d'échec d'un contrôle. Les fichiers `evidence-*` sont accompagnés de leurs empreintes SHA-256. Un résumé s'affiche à la fin de l'exécution.

### Bonus réalisés

Signature Cosign keyless et publication GHCR, SAST, déploiement kind, politique Kyverno, archivage S3 , tableau de bord GitHub Pages .

## 5. Réponses aux questions

### 1. Pourquoi bloquer uniquement les critiques avec correctif ?

Parce que le blocage doit déboucher sur une action. Avec un correctif, on met à jour le composant et le pipeline repasse. Sans correctif, bloquer arrêterait toutes les livraisons, y compris les corrections de sécurité, et pousserait à contourner le contrôle.

Une critique sans correctif n'est pas ignorée pour autant :

1. vérifier si elle est réellement exploitable dans l'application (composant utilisé, exposé, accessible) ;
2. réduire le risque : retirer le paquet, changer d'image de base, désactiver la fonction, filtrer le réseau ;
3. l'inscrire au registre des risques avec un responsable, une justification et une date de revue ;
4. relancer les scans régulièrement et mettre à jour dès qu'un correctif sort.

### 2. Trivy, Syft et Grype

- **Syft** dresse l'inventaire des composants d'une image et produit le SBOM. Il ne cherche pas de vulnérabilités.
- **Grype** compare un SBOM (ou une image) à des bases de vulnérabilités.
- **Trivy** est un scanner polyvalent : vulnérabilités, secrets, mauvaises configurations, et il sait aussi générer un SBOM.

**Recoupement :** Trivy et Grype détectent tous deux les vulnérabilités, et Trivy peut générer un SBOM comme Syft. Leurs résultats peuvent différer (bases et méthodes de correspondance différentes). Ici, Trivy sert de contrôle bloquant et Grype de second avis.

### 3. Log4Shell : à quoi sert le SBOM ?

Le SBOM liste les composants et leurs versions, y compris les dépendances transitives détectées. On peut donc répondre sans reconstruire ni inspecter l'application :

```bash
jq '.components[] | select((.name // "") | test("log4j")) | {name, version, purl}' sbom.cdx.json
grype sbom:sbom.cdx.json
```

Pour Log4Shell (CVE-2021-44228), on cherche `log4j-core` en version 2.x vulnérable, puis on met à jour vers une version corrigée (2.17.1 ou plus récente sur Java 8 et plus). Avec les SBOM conservés, on sait aussi quelles versions déjà livrées contenaient le composant. Grype peut réanalyser un ancien SBOM avec une base à jour.

**Limite :** un composant non détecté (binaire copié à la main, bibliothèque incluse dans une autre archive) peut manquer. Une recherche vide n'est donc pas une preuve absolue.

## 6. Mon apprentissage

- **Ce que je savais déjà :** Docker ; Gitleaks, Trivy, Grype, Syft, Semgrep et Cosign, déjà manipulés.
- **Difficultés rencontrées :** attendre que le webhook Kyverno soit prêt avant d'appliquer la politique
- **À approfondir :** aws

## 7. Utilisation de l'IA
L'IA a été utilisée comme outil d'assistance pour :
- La clarification des exigences techniques et la structuration des étapes de réalisation du projet.
- L'aide à la rédaction et à l'amélioration de certaines parties du README et de la documentation technique.
- La relecture de scripts et l'identification de pistes d'amélioration.

L'implémentation, les choix techniques, les tests et la validation du pipeline ont été réalisés et vérifiés personnellement.
