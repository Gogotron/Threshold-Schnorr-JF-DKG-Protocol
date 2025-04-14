# Threshold-Schnorr JF-DKG Protocol

## Compilation
```sh
make
```

## Usage
Les protocoles sont implémentés pour les corps finis (FF) et les courbes
elliptiques (EC), et des groupes sont disponibles dans le dossier `params` pour
des niveaux de sécurité de 112 et 128 bits.

Par exemple :
```sh
group_type=EC security=112 ./full_sim.sh
```
ou
```sh
group_type=FF security=128 ./full_sim.sh
```
etc.

## Fichiers produits
Dans `cache` se retrouvent les clés publiques et privées des parties, ainsi que
le message signé et la signature produite par chaque partie (toutes les
signatures sont idéntiques entre les parties).
