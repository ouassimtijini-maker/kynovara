# Rejoindre Kynovara (réseau principal ou réseau de test)

> ⚠️ **Logiciel expérimental, lancé sans audit externe : lis d'abord
> [AVIS.md](../AVIS.md).** Les KYNO ne sont pas un placement ; ceux du réseau
> de test n'ont aucune valeur.

> 🔁 **Réseau de test : mise à jour obligatoire avant le bloc 21 000 (vers le
> 2 décembre 2026)** : à partir de ce bloc, sa preuve de travail passe de
> SHA-256 à **RandomX**. Un nœud 0.3.x refusera les nouveaux blocs et restera
> bloqué sur une ancienne chaîne. Passe en 0.4.0 ou plus (section « Mettre à
> jour » plus bas) ; ta chaîne et ton portefeuille sont conservés.

Il te faut un ordinateur sous Windows, macOS ou Linux, **Docker**, environ
2 Go d'espace disque et **1 Go de mémoire libre** (RandomX : 256 Mio par fil
de minage, plus 512 Mio au plus pour vérifier les blocs). **Aucun port à
ouvrir** : ton nœud contacte lui-même le serveur public et n'accepte, par
défaut, aucune connexion venue d'Internet.

| | Réseau principal | Réseau de test |
|---|---|---|
| Serveur public (nœud d'amorçage) | `51.222.143.109:9733` | `51.222.143.109:19733` |
| Bloc de genèse | `8f01bdf34f81a28fca63d00dcaee02af8e314595fc228bfe981ed7193cfc2cd0` | `00000000a8fcd29f180f31ecbe6d2b3a6893eabe8b74c4c65abf3257a9258505` |
| Adresses | `kyn1…` | `tkyn1…` |
| Envois | possibles à partir du bloc 21 600 (environ 30 jours après le lancement du 1er décembre 2026) | possibles depuis le bloc 6 000 (7 novembre 2026) |
| Preuve de travail | **RandomX** dès la genèse | SHA-256 double jusqu'au bloc 20 999, **RandomX** à partir du bloc 21 000 |
| Valeur | aucune promesse ([AVIS.md](../AVIS.md)) | aucune |

**Réseau principal** : les commandes de ce guide visent le réseau de test.
Pour le réseau principal, nomme le conteneur et le volume `kynovara-mainnet`
au lieu de `kynovara`, et ajoute `--network mainnet` au `docker run` (après le
nom de l'image) et à chaque commande `kynovara-cli`. Par exemple :
`docker exec kynovara-mainnet kynovara-cli --network mainnet --datadir /data info`.

Installer Docker : [Docker Desktop](https://www.docker.com/products/docker-desktop/)
sous Windows ou macOS ; sous Ubuntu ou Debian, `sudo apt install docker.io`
(puis ajoute `sudo` devant chaque commande `docker`).

## Voie rapide : l'image officielle

Pour ne rien compiler, saute les étapes 1 et 2, et remplace `kynovara:1.0.0`
par `ghcr.io/ouassimtijini-maker/kynovara:1.0.0` dans les commandes suivantes.
GitHub construit cette image à partir du code de la version, après avoir
relancé tous les tests ; Docker la télécharge au premier démarrage.

Elle vise les processeurs x86-64, ceux de la plupart des PC et des serveurs.
Sur un appareil ARM (Mac Apple Silicon, Raspberry Pi…), ou pour ne faire
confiance qu'au code source, suis les étapes 1 et 2.

## 1. Télécharger et vérifier

Télécharge `kynovara-1.0.0.zip` sur la
[page des versions](https://github.com/ouassimtijini-maker/kynovara/releases)
et compare son empreinte SHA-256 à celle qui est publiée à côté :

```powershell
Get-FileHash .\kynovara-1.0.0.zip          # Windows (PowerShell)
```

```sh
shasum -a 256 kynovara-1.0.0.zip           # macOS ou Linux
```

Décompresse l'archive : tu obtiens le dossier `kynovara-1.0.0`.

## 2. Construire l'image (une fois, 10 à 20 minutes)

```sh
cd kynovara-1.0.0
docker build -t kynovara:1.0.0 .
```

La construction compile le code source et relance **tous les tests** du
projet ; elle s'arrête si un seul échoue.

## 3. Démarrer le nœud

```sh
docker run -d --name kynovara --restart unless-stopped --cpus 2 -v kynovara:/data kynovara:1.0.0
```

Le nœud rejoint le serveur public et télécharge la chaîne. `--cpus 2` le limite
à deux cœurs (minage compris). Pour voir où il en est :

```sh
docker exec kynovara kynovara-cli --datadir /data info
```

## 4. Créer ton portefeuille

```sh
docker exec -it kynovara kynovara-cli --datadir /data wallet create
```

**Note les 24 mots sur papier** : eux seuls permettent de recréer le
portefeuille (`wallet restore`). Le mot de passe ne s'affiche pas pendant que
tu le tapes, c'est normal. Copie l'adresse `tkyn1…` affichée.

## 5. Miner (facultatif)

Recrée le conteneur avec ton adresse ; la chaîne et le portefeuille restent
dans le volume `kynovara` :

```sh
docker rm -f kynovara
docker run -d --name kynovara --restart unless-stopped --cpus 2 -v kynovara:/data kynovara:1.0.0 --mine --mining-address <ton-adresse-tkyn1> --threads 2
```

Le minage reprend tout seul après un redémarrage de l'ordinateur. Une
récompense de minage devient dépensable 100 blocs plus tard (environ 3 h 20).

À partir du bloc 21 000, le minage se fait en **RandomX**, conçu pour les
processeurs ordinaires : compte environ **60 essais par seconde et par fil**
(contre des millions en SHA-256 : c'est normal, la difficulté est réglée en
conséquence) et 256 Mio de mémoire par fil. Le premier bloc de chaque
nouvelle clé RandomX (tous les 2 048 blocs) demande un tiers de seconde de
préparation.

## 6. Suivre

```sh
docker exec kynovara kynovara-cli --datadir /data info                 # hauteur, pairs, minage
docker exec -it kynovara kynovara-cli --datadir /data wallet balance   # solde
docker logs -f kynovara                                                # journal du nœud
```

## Bon à savoir

- **Période de rodage** : jusqu'au bloc 6 000, on mine mais aucun envoi n'est
  accepté (règle de consensus fixée d'avance). Ensuite, les envois
  fonctionnent normalement : `wallet send <adresse> <montant>`.
- **Points de contrôle signés** : pendant le lancement, le fondateur signe les
  nouveaux blocs avec une clé déléguée par sa clé maîtresse
  (`c74fc55981208da99ae742604ed4963a4de89d8dd21d0559f0943521114ef6be`). Ton
  nœud refuse toute chaîne qui contredit ces signatures : une puissance de
  calcul majoritaire ne peut pas réécrire l'historique signé. Ce mécanisme
  s'arrête définitivement au bloc 525 600 ; voir la
  [spécification](SPECIFICATION.md), § 14.
- **Mettre à jour** : construis la nouvelle image (`docker build -t
  kynovara:<version> .`) ou prends l'image officielle de la nouvelle version,
  puis `docker rm -f kynovara` et relance `docker run`
  avec la nouvelle image. Le volume garde la chaîne et le portefeuille. Sur
  le réseau de test, passe en 0.4.0 ou plus **avant le bloc 21 000** ; `info`
  affiche « RandomX à partir du bloc 21000 (dans N blocs) » quand c'est fait.
- **Blocs RandomX** : à partir du bloc 21 000, l'identifiant d'un bloc ne
  commence plus par des zéros. C'est normal : il reste le double SHA-256 de
  l'en-tête, mais la preuve de travail est désormais l'empreinte RandomX
  ([spécification](SPECIFICATION.md), § 6 bis).
- **Arrêter / reprendre** : `docker stop kynovara`, puis `docker start kynovara`.
- **Tout effacer** : `docker rm -f kynovara` puis `docker volume rm kynovara`.
  Cela efface aussi le portefeuille : garde tes 24 mots.
- **Sans Docker** : `cargo build --release` (Rust 1.97, plus CMake et un
  compilateur C++ pour RandomX) produit `kynovarad` et `kynovara-cli` ; voir
  [DEMARRAGE.md](DEMARRAGE.md). Sous Windows, Smart App Control peut bloquer
  des programmes non signés : Docker évite ce problème.
- **Système durci** (systemd `MemoryDenyWriteExecute=yes`, SELinux
  `deny_execmem`…) : le nœud le détecte au démarrage et calcule RandomX sans
  compilateur à la volée (plus lent). Le message « le système refuse le
  compilateur à la volée » le signale ; `KYNOVARA_RANDOMX_JIT=0` force ce mode.

---

## Join Kynovara (English)

**Main network** (launched on December 1, 2026, without an external audit;
read `AVIS.md` first): follow the steps below, but name the container and the
volume `kynovara-mainnet` and add `--network mainnet` to `docker run` (after
the image name) and to every `kynovara-cli` command. The node finds the
public seed `51.222.143.109:9733` by itself; addresses start with `kyn1`;
transfers are locked until block 21,600 (about 30 days after launch). KYNO
are not an investment and come with no promise of value.

**Test network: KYNO have no value; nothing is for sale.** With Docker:
download `kynovara-1.0.0.zip` from the
[releases page](https://github.com/ouassimtijini-maker/kynovara/releases),
check its SHA-256 against the one published next to it, unzip, then
`docker build -t kynovara:1.0.0 .` and
`docker run -d --name kynovara --restart unless-stopped --cpus 2 -v kynovara:/data kynovara:1.0.0`.
To skip the build on an x86-64 machine, use the official image
`ghcr.io/ouassimtijini-maker/kynovara:1.0.0` instead of `kynovara:1.0.0`.
The node finds the public seed `51.222.143.109:19733` by itself; no port
needs to be opened. Create a wallet with
`docker exec -it kynovara kynovara-cli --datadir /data wallet create`, and to
mine, recreate the container with
`--mine --mining-address <your-tkyn1-address> --threads 2`. Transfers are
locked until block 6,000 (around November 7, 2026).

**Mandatory upgrade before block 21,000 (around December 2, 2026)**: proof
of work switches from SHA-256 to RandomX at that block; 0.3.x nodes will stay
stuck on an old chain. RandomX needs about 256 MiB per mining thread plus up
to 512 MiB for block verification, and mines about 60 hashes per second per
thread.
