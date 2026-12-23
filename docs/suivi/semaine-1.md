# Fiche de suivi n°1 — Cadrage et données

**Projet** : Agent autonome de résolution d’incidents IT  
**Équipe** : Hiba Ayatallah et Manal Wassila  
**Période** : semaine 1, dates à renseigner  
**Statut** : synthèse technique à valider par l’équipe

## Objectifs

- Définir le périmètre du prototype et son architecture.
- Examiner le dataset Mendeley et préparer son ingestion.

## Réalisations

- Architecture modulaire documentée dans `docs/architecture.md`.
- Module d’ingestion des fichiers ZIP et XLSX avec validation du format.
- Normalisation des alertes de la feuille `Datos finales`.
- Inspection de 311 alertes, dont 282 alertes SSH.

## Difficultés et solutions

Le classeur contient des alertes et ne fournit pas les séries brutes complètes ni les résultats de correction. L’ingestion conserve cette distinction et les unités temporelles non documentées restent inconnues.

## Suite prévue

Développer le monitoring local et les agents spécialisés, puis intégrer le diagnostic.

## Validation de l’équipe

Date et observations à compléter par Hiba et Manal.
