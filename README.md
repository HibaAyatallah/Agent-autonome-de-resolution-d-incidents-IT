# Agent autonome de résolution d'incidents IT

<div align="center">

![Python](https://img.shields.io/badge/Python-3.11-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-Backend-009688?logo=fastapi)
![SQLite](https://img.shields.io/badge/SQLite-Database-003B57?logo=sqlite)
![SQLAlchemy](https://img.shields.io/badge/SQLAlchemy-ORM-red)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-Optional-4169E1?logo=postgresql)
![GitHub Actions](https://img.shields.io/badge/GitHub_Actions-CI-2088FF?logo=githubactions)
![Architecture](https://img.shields.io/badge/Architecture-Multi--Agents-purple)

### Système intelligent de diagnostic et de gestion des incidents informatiques

**Hiba Ayatallah & Manal Wassila**

EMSI Casablanca — Data Science et Intelligence Artificielle

Année universitaire 2026–2027

</div>

---

## 📌 Présentation du projet

Ce projet consiste à concevoir et développer un système intelligent
multi-agents destiné à améliorer la gestion des incidents informatiques
au sein d'une infrastructure IT.

Le système exploite plusieurs agents spécialisés capables d'analyser
les événements de monitoring, les ressources système, les informations
réseau et les alertes de sécurité afin d'établir un diagnostic structuré
et de proposer des plans de remédiation adaptés.

L'architecture repose sur une collaboration entre les agents,
une mémoire persistante des incidents, un mécanisme de raisonnement
et un processus de validation humaine.

La solution constitue une étape vers l'automatisation intelligente
de la résolution des incidents IT, tout en privilégiant la sécurité,
la traçabilité et le contrôle humain.

---

## 🎯 Objectifs du projet

- Collecter et normaliser les alertes informatiques.
- Surveiller les ressources système.
- Identifier les anomalies et les incidents potentiels.
- Analyser les logs et les mesures disponibles.
- Coordonner plusieurs agents spécialisés.
- Identifier les causes probables des incidents.
- Générer des diagnostics structurés et explicables.
- Proposer des plans de remédiation sécurisés.
- Intégrer un mécanisme de validation humaine.
- Vérifier les observations réalisées après intervention.
- Conserver un historique des incidents et des décisions.
- Faciliter la supervision des incidents à travers un tableau de bord.

---

## 🛠️ Technologies utilisées

| Domaine | Technologies |
|---|---|
| Langage de programmation | Python 3.11 |
| Backend | FastAPI |
| Serveur ASGI | Uvicorn |
| Base de données | SQLite |
| Base de données alternative | PostgreSQL |
| ORM | SQLAlchemy |
| Architecture | Système multi-agents |
| Raisonnement | Mécanisme déterministe fondé sur les preuves |
| Monitoring | Collecte de métriques système et sondes réseau |
| Interface utilisateur | Tableau de bord web |
| Dataset | Mendeley Data |
| Tests automatisés | Unittest |
| Qualité du code | Ruff |
| Intégration continue | GitHub Actions |
| Versionnage | Git et GitHub |
| Configuration | Variables d'environnement |

---

## 🏗️ Architecture générale

```mermaid
flowchart TD

    A[Sources de données] --> B[Ingestion et normalisation]
    C[Monitoring système] --> B
    D[Signalement utilisateur] --> E[Agent coordinateur]
    B --> E

    E --> F[Agent Logs]
    E --> G[Agent Système]
    E --> H[Agent Réseau]
    E --> I[Agent Sécurité]

    F --> J[Rapports structurés]
    G --> J
    H --> J
    I --> J

    J --> K[Agent de raisonnement]

    L[(Mémoire des incidents)] --> K
    K --> M[Diagnostic et hypothèses]

    M --> N[Plan de remédiation]
    M --> L

    N --> O{Validation humaine}

    O -->|Refus| P[Plan rejeté]
    O -->|Approbation| Q[Intervention humaine]

    Q --> R[Agent de vérification]
    R --> S[Observation post-intervention]

    S --> L
    S --> T[Tableau de bord]

    L --> T
    P --> T
```

L'architecture sépare les responsabilités de chaque composant afin
de faciliter la maintenance, la traçabilité des décisions et
l'évolution progressive du système.

---

## 🤖 Architecture multi-agents

### 1. Agent coordinateur

L'agent coordinateur représente le point central de l'architecture.

Ses principales responsabilités sont :

- Réception des incidents.
- Distribution du contexte aux agents spécialisés.
- Exécution parallèle des analyses.
- Centralisation des rapports.
- Détermination de la catégorie et de la priorité initiales.
- Suivi de l'état des agents et de leur chronologie d'exécution.

### 2. Agent Logs

L'agent Logs est chargé de l'analyse des événements et des messages
provenant des sources de monitoring.

Il permet de :

- Examiner les messages d'erreur.
- Identifier les anomalies documentées.
- Extraire les informations pertinentes.
- Produire un rapport de diagnostic structuré.

### 3. Agent Système

L'agent Système analyse les ressources de l'infrastructure.

Les principales ressources surveillées sont :

- Utilisation du processeur (CPU).
- Consommation de mémoire RAM.
- Occupation du disque.
- Dépassement des seuils configurés.

### 4. Agent Réseau

L'agent Réseau examine les informations liées à la connectivité
et à l'accessibilité des services.

Ses responsabilités comprennent :

- Vérification des cibles TCP autorisées.
- Analyse de l'accessibilité réseau.
- Observation de la latence.
- Identification des anomalies de connectivité.

### 5. Agent Sécurité

L'agent Sécurité analyse les événements pouvant indiquer
un comportement anormal.

Il examine notamment :

- Les alertes de sécurité disponibles.
- Les échecs d'authentification.
- Les comportements suspects signalés.
- Les preuves nécessaires à une investigation complémentaire.

### 6. Agent de raisonnement

L'agent de raisonnement synthétise les résultats transmis
par les agents spécialisés.

Il permet de :

- Corréler les observations disponibles.
- Identifier des hypothèses de diagnostic.
- Associer les hypothèses à leurs preuves.
- Déterminer un niveau de confiance motivé.
- Identifier les informations manquantes.
- Proposer des vérifications complémentaires.
- Exploiter le contexte des incidents historiques similaires.

Les hypothèses produites ne sont jamais présentées comme
des causes confirmées en l'absence de preuves suffisantes.

### 7. Module de remédiation

Le module de remédiation génère des propositions de vérification
et d'intervention à partir du diagnostic.

Dans la version actuelle, il permet de :

- Générer des plans de remédiation.
- Justifier les propositions par des preuves disponibles.
- Identifier les risques et les limites.
- Soumettre les propositions à une validation humaine.
- Historiser les décisions d'approbation ou de refus.

Aucune commande système n'est exécutée automatiquement.

### 8. Agent de vérification

L'agent de vérification analyse les observations collectées
après une intervention manuelle déclarée.

Il permet notamment de :

- Examiner les nouvelles mesures CPU, RAM et disque.
- Comparer les observations aux seuils du plan.
- Vérifier l'accessibilité d'une cible réseau.
- Enregistrer les résultats de vérification.
- Identifier la nécessité d'investigations complémentaires.

Une observation favorable ne suffit pas à confirmer automatiquement
la causalité ou la résolution définitive de l'incident.

---

## 📊 Dataset

### Systems monitoring platform for AI incident response

Le projet exploite un jeu de données disponible publiquement
sur la plateforme Mendeley Data.

**Source :**

[Systems monitoring platform for AI incident response](https://data.mendeley.com/datasets/md7x42rcbm/1)

### Caractéristiques du dataset

| Caractéristique | Valeur |
|---|---|
| Format | Excel (.xlsx) |
| Fichier source | results.xlsx |
| Feuille principale | Datos finales |
| Feuille complémentaire | Hoja 5 |
| Nombre d'observations | 311 |
| Nombre de colonnes | 6 |
| Alertes de type log | 303 |
| Alertes de type usage | 8 |
| Format des alertes | Payload JSON |
| Statut des alertes | firing |

### Répartition des alertes

```mermaid
pie showData
    title Répartition des 311 alertes
    "Alertes Log" : 303
    "Alertes Usage" : 8
```

Les données contiennent notamment :

- Des échecs d'authentification SSH.
- Des alertes CPU.
- Des alertes liées à la mémoire RAM.
- Des alertes réseau.
- Des erreurs de collecte.
- Des absences de données de monitoring.

### Justification du choix du dataset

Ce dataset a été sélectionné car il fournit des événements
proches des alertes générées par une plateforme de monitoring.

Il permet notamment de :

- Tester le processus d'ingestion.
- Normaliser des payloads JSON.
- Classifier les alertes informatiques.
- Alimenter l'agent Logs.
- Tester le triage initial des incidents.
- Étudier les informations temporelles disponibles.

### Périmètre d'exploitation des données

Le dataset constitue un historique d'alertes et ne contient
pas les mesures système brutes, les journaux complets,
les traces réseau détaillées ou les résultats de remédiation.

Les unités des champs temporels ne sont pas clairement
documentées dans le classeur.

Les analyses des agents Système et Réseau sont donc complétées
par des observations collectées directement ou par des scénarios
simulés.

Aucun résultat de résolution n'est déduit des seules alertes
historiques.

---

## 🔄 Pipeline de traitement

```mermaid
flowchart LR

    A[Dataset Excel] --> B[Ingestion]
    B --> C[Normalisation JSON]
    C --> D[Classification des alertes]
    D --> E[Diagnostic multi-agents]
    E --> F[Raisonnement]
    F --> G[Plan de remédiation]
    G --> H[Validation humaine]
    H --> I[Intervention manuelle]
    I --> J[Vérification]
    J --> K[(Historisation)]
```

---

## 📋 Phases de réalisation

| Phase | Description | Réalisation |
|---|---|---|
| Phase 1 | Architecture et cadrage | Définition des besoins, choix technologiques et conception initiale |
| Phase 2 | Ingestion des données | Lecture, inspection et normalisation du dataset Mendeley |
| Phase 3 | Monitoring | Collecte des métriques système et sondes réseau |
| Phase 4 | Agents spécialisés | Développement des agents Logs, Système, Réseau et Sécurité |
| Phase 5 | Agent coordinateur | Orchestration et exécution parallèle des agents |
| Phase 6 | Raisonnement | Génération d'hypothèses fondées sur les preuves |
| Phase 7 | Mémoire persistante | Stockage des diagnostics et historique des incidents |
| Phase 8 | Historique et supervision | Consultation des diagnostics via l'API et le tableau de bord |
| Phase 9 | Remédiation proposée | Génération de plans sécurisés en attente de validation |
| Phase 10 | Validation humaine | Enregistrement des décisions d'approbation ou de refus |
| Phase 11 | Interface de validation | Gestion des décisions depuis le tableau de bord |
| Phase 12 | Gestion des réviseurs | Configuration de plusieurs identités et jetons distincts |
| Phase 13 | Vérification | Analyse des observations collectées après intervention manuelle |

---

## ⚙️ Installation et configuration

### 1. Cloner le dépôt

```bash
git clone <URL_DU_DEPOT>
cd <NOM_DU_DEPOT>
```

### 2. Créer un environnement virtuel

```bash
python -m venv .venv
```

### 3. Activer l'environnement

**Windows PowerShell :**

```powershell
.\.venv\Scripts\Activate.ps1
```

**Linux / macOS :**

```bash
source .venv/bin/activate
```

### 4. Installer les dépendances

Suivre les instructions d'installation disponibles dans :

[Documentation de l'architecture](docs/architecture.md)

### 5. Configurer les variables d'environnement

Créer un fichier `.env` à partir du fichier `.env.example`
et configurer les paramètres nécessaires :

- Connexion à la base de données.
- Seuils CPU, RAM et disque.
- Cibles réseau autorisées.
- Paramètres de validation humaine.
- Identifiants et jetons des réviseurs.

Les secrets ne doivent jamais être publiés dans le dépôt Git.

---

## 📥 Préparation des données

Exécuter le module d'ingestion :

```bash
python -m incident_response.dataset
```

Les données normalisées et le rapport d'inspection sont générés dans :

```text
data/processed/
```

---

## 📡 Lancement du monitoring

```bash
python -m incident_response.monitoring --interval 5
```

Cette commande lance la collecte continue des observations
à un intervalle de cinq secondes.

Les seuils système et les cibles TCP autorisées peuvent
être configurés dans le fichier `.env`.

---

## 🚀 Lancement de l'API

```bash
uvicorn incident_response.main:app --app-dir backend/src --reload
```

### API

http://localhost:8000

### Documentation Swagger

http://localhost:8000/docs

### Tableau de bord

http://localhost:8000/dashboard

---

## 🔌 Endpoints de l'API

| Méthode | Endpoint | Description |
|---|---|---|
| GET | `/api/v1/monitoring/snapshot` | Consultation des observations de monitoring |
| POST | `/api/v1/incidents/diagnose` | Diagnostic multi-agents |
| GET | `/api/v1/incidents/history` | Consultation de l'historique des incidents |
| GET | `/api/v1/incidents/{incident_id}/remediation-plan` | Consultation du plan proposé |
| POST | `/api/v1/incidents/{incident_id}/remediation-plan/decision` | Enregistrement d'une décision humaine |
| POST | `/api/v1/incidents/{incident_id}/verification` | Enregistrement et analyse d'une observation post-intervention |
| GET | `/dashboard` | Interface de supervision |

L'historique prend en charge les filtres suivants :

- `q` : recherche textuelle.
- `priority` : filtrage par priorité.
- `category` : filtrage par catégorie.
- `limit` : nombre de résultats.
- `offset` : pagination.

---

## 🧠 Mémoire persistante des incidents

La mémoire persistante repose sur SQLAlchemy et SQLite.

```text
data/incidents.db
```

Elle permet de conserver :

- Les informations relatives aux incidents.
- Les catégories et priorités.
- Les observations et preuves.
- Les hypothèses de diagnostic.
- Les plans de remédiation proposés.
- Les décisions des réviseurs.
- Les observations post-intervention.
- La chronologie des événements.

Les incidents historiques similaires sont utilisés comme contexte
complémentaire, sans confirmer automatiquement les nouvelles
hypothèses ni augmenter leur niveau de confiance.

Les informations sensibles telles que les adresses IP,
les adresses e-mail et certaines chaînes de type secret
sont masquées dans les descriptions stockées.

PostgreSQL peut également être configuré à l'aide de
`DATABASE_URL` et de l'extra `.[postgres]`.

---

## 🖥️ Tableau de bord

Le tableau de bord permet de centraliser les informations
nécessaires à la supervision des incidents IT.

### Fonctionnalités

- Consultation des diagnostics.
- Visualisation des catégories et priorités.
- Consultation des constats et hypothèses.
- Accès à l'historique des incidents.
- Consultation des plans de remédiation.
- Approbation ou refus des propositions.
- Consultation des décisions enregistrées.
- Suivi des observations de vérification.
- Affichage des motifs de blocage.

Les alertes historiques ne sont pas automatiquement présentées
comme des incidents résolus.

---

## 🔐 Sécurité et garde-fous

La sécurité constitue un élément central de l'architecture.

### Mécanismes intégrés

- Validation humaine des propositions.
- Restriction des cibles réseau.
- Vérifications proposées en lecture seule.
- Journalisation des décisions.
- Identification des réviseurs côté serveur.
- Masquage des informations sensibles.
- Justification des hypothèses par des preuves.
- Absence d'exécution automatique de commandes système.
- Conservation des motifs de blocage.
- Séparation entre approbation, intervention et vérification.

### Configuration des réviseurs

Le système prend en charge les variables d'environnement suivantes :

| Variable | Description |
|---|---|
| `REMEDIATION_APPROVAL_TOKEN` | Jeton du mécanisme de validation initial |
| `REMEDIATION_APPROVER_ID` | Identifiant du réviseur initial |
| `REMEDIATION_REVIEWERS` | Configuration de plusieurs réviseurs |

Chaque réviseur peut disposer d'un identifiant et d'un jeton distinct.

Les secrets doivent comporter au minimum 32 caractères
et rester confidentiels.

L'API utilise l'en-tête suivant pour valider les décisions :

```text
X-Approval-Token
```

Ce mécanisme repose sur des jetons porteurs statiques.
Il ne constitue pas une solution complète de gestion des identités
et des autorisations pour un environnement de production.

---

## ✅ Workflow de validation humaine

```mermaid
stateDiagram-v2

    [*] --> PendingApproval

    PendingApproval --> Approved : Approbation
    PendingApproval --> Rejected : Refus

    Approved --> ManualIntervention : Intervention déclarée

    ManualIntervention --> Verification : Observation transmise

    Verification --> ObservationRecorded

    Rejected --> [*]
    ObservationRecorded --> [*]
```

Une approbation n'entraîne aucune exécution automatique.

L'état d'exécution système reste :

```text
not_executed
```

Les observations favorables après intervention sont enregistrées
sans confirmer automatiquement la résolution de l'incident.

---

## 💡 Exemple de fonctionnement

### Scénario : ralentissement d'un serveur

1. Le monitoring observe un dépassement du seuil d'utilisation
   de la mémoire RAM.
2. L'agent coordinateur transmet le contexte aux agents spécialisés.
3. Les agents analysent les informations disponibles.
4. L'agent Système identifie une consommation élevée de mémoire.
5. L'agent de raisonnement formule une hypothèse de diagnostic.
6. Le système propose un plan de vérification.
7. Un réviseur examine les preuves et approuve ou refuse le plan.
8. Une intervention manuelle peut être effectuée.
9. Une observation post-intervention est transmise à l'API.
10. L'agent de vérification compare les nouvelles observations
    aux seuils définis.
11. Le résultat est enregistré dans l'historique.

Ce scénario illustre le fonctionnement attendu du système.
Il ne constitue pas un résultat expérimental de résolution confirmé.

---

## 🧪 Tests et qualité logicielle

Le projet intègre un processus de contrôle automatisé
de la qualité du code.

Les vérifications reposent sur :

- Ruff pour l'analyse statique du code.
- Unittest pour les tests automatisés.
- GitHub Actions pour l'intégration continue.

### Analyse du code

```bash
ruff check .
```

Les commandes exactes de lancement de la suite de tests
sont définies dans le projet et son workflow GitHub Actions.

Le pipeline d'intégration continue est exécuté lors des push
et pull requests vers la branche `main`.

---

## 📈 Perspectives d'évolution

Les prochaines évolutions envisagées sont :

- Intégration de modèles de langage avancés (LLM).
- Enrichissement des capacités de raisonnement multi-agents.
- Exploitation d'une mémoire sémantique des incidents.
- Recherche intelligente d'incidents similaires.
- Intégration de nouvelles sources de monitoring.
- Enrichissement du tableau de bord et des indicateurs.
- Mise en place d'une authentification complète avec gestion des rôles.
- Automatisation contrôlée des actions de remédiation.
- Vérification sur des fenêtres temporelles plus longues.
- Déploiement dans des environnements IT supervisés.

---

## 📖 Documentation

| Ressource | Description |
|---|---|
| [Architecture du projet](docs/architecture.md) | Conception, choix technologiques et instructions d'installation |
| `.env.example` | Exemple de configuration des variables d'environnement |
| [Dataset Mendeley](https://data.mendeley.com/datasets/md7x42rcbm/1) | Source des données |
| `/docs` | Documentation interactive de l'API Swagger |
| `/dashboard` | Interface de supervision |

---

## 👩‍💻 Équipe du projet

<table align="center">
  <tr>
    <td align="center" width="250">
      <strong>Hiba Ayatallah</strong>
      <br>
      Étudiante ingénieure
      <br>
      Data Science & Intelligence Artificielle
      <br><br>
      <a href="https://github.com/HibaAyatallah">
        Profil GitHub
      </a>
    </td>
    <td align="center" width="250">
      <strong>Manal Wassila</strong>
      <br>
      Étudiante ingénieure
      <br>
      Data Science & Intelligence Artificielle
    </td>
  </tr>
</table>

### Répartition des contributions

| Membre | Contribution |
|---|---:|
| Hiba Ayatallah | 50 % |
| Manal Wassila | 50 % |

Le projet a été réalisé en collaboration, avec une répartition
équilibrée des contributions entre les deux membres de l'équipe.

---

<div align="center">

**Agent autonome de résolution d'incidents IT**

EMSI Casablanca — 2026–2027

**Hiba Ayatallah & Manal Wassila**

</div>
