<p align="center">
  <img src="logo/kyno-logo.png" alt="KYNO · Kynovara" width="320">
</p>

# Kynovara

**Kynovara** est une cryptomonnaie à preuve de travail écrite en Rust, de zéro :
son propre réseau, son propre bloc de genèse, son propre minage.

> ⚠️ **Logiciel expérimental, lancé sans audit externe ni vérification
> juridique.** Les KYNO ne sont pas un placement : aucune promesse de valeur.
> Ceux du réseau de test n'ont aucune valeur. Lis [AVIS.md](AVIS.md).

> **État du projet : version 1.0.0. Réseau principal lancé le 1er décembre
> 2026** (genèse `8f01bdf3…2cd0`), sans pièce créée à l'avance ; aucun envoi
> possible avant le bloc 21 600, environ 30 jours. Réseau de test public
> ouvert depuis le 31 octobre 2026.

> 🔁 **Réseau de test : mise à jour obligatoire avant le bloc 21 000 (vers le
> 2 décembre 2026)** : sa preuve de travail passe de SHA-256 à **RandomX**.
> Les nœuds 0.3.x resteront bloqués sur l'ancienne chaîne.

## Rejoindre le réseau principal

Avec Docker, sans rien compiler, grâce à l'image officielle que GitHub
construit à partir du code de chaque version (détails :
[docs/REJOINDRE.md](docs/REJOINDRE.md)) :

```sh
docker run -d --name kynovara-mainnet --restart unless-stopped --cpus 2 -v kynovara-mainnet:/data ghcr.io/ouassimtijini-maker/kynovara:1.0.0 --network mainnet
docker exec kynovara-mainnet kynovara-cli --network mainnet --datadir /data info
```

Le nœud trouve seul le serveur public `51.222.143.109:9733` ; aucun port à
ouvrir. On mine dès maintenant, mais les envois sont bloqués jusqu'au
bloc 21 600 (période de rodage).

L'image vise les processeurs x86-64. Sur un appareil ARM (Mac Apple
Silicon…), ou pour ne faire confiance qu'au code source, compile-la toi-même
à partir de l'archive de la
[dernière version](https://github.com/ouassimtijini-maker/kynovara/releases).

## Rejoindre le réseau de test

Mêmes commandes, sans `--network mainnet`, avec un autre nom de conteneur et
de volume :

```sh
docker run -d --name kynovara --restart unless-stopped --cpus 2 -v kynovara:/data ghcr.io/ouassimtijini-maker/kynovara:1.0.0
docker exec kynovara kynovara-cli --datadir /data info
```

Le nœud trouve seul le serveur public `51.222.143.109:19733`. Les KYNO du
réseau de test n'ont aucune valeur.

## Défi : casse Kynovara

On te met au défi de casser le réseau de test, jusqu'au bloc 25 000 :
réécrire l'historique signé, dépenser deux fois les mêmes KYNO, faire planter
un nœud. Aucun prix, ni en argent ni en KYNO : chaque faille confirmée inscrit
son auteur au [Mur des casseurs](MUR-DES-CASSEURS.md).

- Règlement : [DEFI.md](DEFI.md)
- Tableau du réseau en direct : <https://ouassimtijini-maker.github.io/kynovara/>
- Signaler une faille en privé : [Report a vulnerability](https://github.com/ouassimtijini-maker/kynovara/security/advisories/new)

## Ce qu'il y a dedans

| Programme | Rôle |
|---|---|
| `kynovarad` | Le **nœud** : stocke la chaîne, se connecte aux autres nœuds, valide et relaie blocs et transactions, **mine**, et expose une interface de commande locale (RPC). |
| `kynovara-cli` | Le **portefeuille** et l'outil de commande : phrase de récupération de 24 mots, adresses, solde, envois, pilotage du nœud et du minage. |

En bref, techniquement :

- **Preuve de travail RandomX** (comme Monero), conçue pour les processeurs ordinaires : pas d'avantage décisif pour les machines spécialisées (ASIC), ni pour la puissance SHA-256 louée à l'heure ; bloc toutes les **2 minutes** en moyenne (le testnet passe de SHA-256 à RandomX au bloc 21 000) ;
- **ajustement de difficulté LWMA** à chaque bloc (réagit vite aux changements de puissance de calcul) ;
- **modèle UTXO** (comme Bitcoin), signatures **Ed25519** non malléables ;
- **émission** : 50 KYNO par bloc, divisée par deux environ tous les 4 ans, environ **105 millions** de KYNO au total, **aucune pré-extraction** ;
- adresses **Bech32m** (`kyn1…`, `tkyn1…` en test) qui détectent les fautes de frappe ;
- portefeuille déterministe (**BIP-39** + **SLIP-0010**), fichier chiffré **Argon2id + XChaCha20-Poly1305** ;
- réseau pair-à-pair maison (TCP), synchronisation, relais, bannissement des pairs abusifs ;
- **période de rodage** : pendant un temps fixé d'avance, on mine mais aucun envoi n'est possible ; ensuite, crypto normale, automatiquement ;
- **points de contrôle signés** par le fondateur pendant le lancement : un attaquant majoritaire ne peut plus réécrire l'historique signé (clé maîtresse hors ligne, alerte en cas de contradiction, fin programmée) ;
- **aucune ligne de code `unsafe`** dans Kynovara, dépendances limitées à des bibliothèques reconnues (dont l'implémentation C++ de référence de RandomX, auditée quatre fois pour Monero).

Le nom **Kynovara**, le ticker **KYNO** et les préfixes d'adresse
**`kyn` / `tkyn` / `rkyn`** sont choisis ; la vérification de marque et l'avis
juridique restent à faire : voir [docs/DECISIONS.md](docs/DECISIONS.md).

## Les trois réseaux

| Réseau | À quoi il sert | Ports (P2P / RPC) |
|---|---|---|
| `regtest` | Découverte et tests : les blocs se minent **instantanément** sur commande. | 29733 / 29734 |
| `testnet` | Réseau de test avec une **vraie difficulté** : pour miner sur ton PC, seul ou avec d'autres machines. | 19733 / 19734 |
| `mainnet` | Le **réseau principal**, lancé le 1er décembre 2026 (envois possibles à partir du bloc 21 600). | 9733 / 9734 |

## Par où commencer

0. **Rejoindre le réseau principal ou le réseau de test** (Docker) : [docs/REJOINDRE.md](docs/REJOINDRE.md)
1. **Installer et compiler** : [docs/INSTALLATION-WINDOWS.md](docs/INSTALLATION-WINDOWS.md)
2. **Premiers pas** (créer un portefeuille, miner, envoyer) : [docs/DEMARRAGE.md](docs/DEMARRAGE.md)
3. **Comprendre les règles** : [docs/SPECIFICATION.md](docs/SPECIFICATION.md)
4. **Interface RPC** (pour tes propres outils) : [docs/RPC.md](docs/RPC.md)
5. **Décisions du projet** : [docs/DECISIONS.md](docs/DECISIONS.md)
6. **Feuille de route et lancement du réseau principal** : [docs/LANCEMENT.md](docs/LANCEMENT.md)
7. **Rapport d'audit** : [AUDIT.md](AUDIT.md)

## Organisation du code

```
kynovara/
├── crates/
│   ├── kynovara-core/     règles de consensus (aucun accès réseau ni disque)
│   │   └── src/           types, encodage, crypto, PoW, difficulté, validation,
│   │                      état UTXO, réorganisations, mempool, minage
│   ├── kynovara-node/     le nœud kynovarad (P2P, stockage, mineur, RPC)
│   └── kynovara-wallet/   le portefeuille et kynovara-cli
├── docs/                  documentation (en français)
├── AUDIT.md               rapport d'audit
└── rust-toolchain.toml    version exacte de Rust utilisée (installée automatiquement)
```

## Tests

```
cargo test --workspace
```

La suite (190 tests) couvre les vecteurs officiels (RFC 8032, BIP-39,
BIP-350, SLIP-0010, FIPS 180), les règles de consensus, les réorganisations,
un test différentiel de la chaîne, des tests aléatoires et adverses (faux
pairs malveillants, 300 000 entrées altérées), des pannes de disque simulées,
plusieurs vrais nœuds qui se synchronisent en réseau, et un scénario complet
avec le vrai binaire `kynovara-cli`.

## Sécurité, en deux phrases

- La **phrase de 24 mots** est la seule sauvegarde qui compte : écris-la sur
  papier, ne la photographie pas, ne la tape jamais sur un site web.
- Ne donne jamais ton fichier `.cookie` ni ton `wallet.json` + mot de passe à
  quelqu'un (ni à un outil en ligne).

## Licence

Au choix de l'utilisateur : licence **MIT** ([LICENSE-MIT](LICENSE-MIT)) ou
**Apache 2.0** ([LICENSE-APACHE](LICENSE-APACHE)), comme Rust. Toutes deux
autorisent la réutilisation du code et le fournissent **sans aucune
garantie**. Les bibliothèques utilisées sont sous licences MIT, Apache-2.0 ou
BSD-3-Clause, compatibles.
