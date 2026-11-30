# Banc d'essai différentiel Ed25519

Ce programme vérifie que deux versions des bibliothèques de signature rendent
exactement les mêmes verdicts pour la règle de consensus de Kynovara
([docs/SPECIFICATION.md](../../docs/SPECIFICATION.md), § 4) :

- **ancienne** : `ed25519-dalek` 2.2.0 sur `curve25519-dalek` 4.1.3
  (Kynovara jusqu'à la 0.4.0) ;
- **nouvelle** : `ed25519-dalek` 3.0.0 sur `curve25519-dalek` 5.1.0
  (depuis la 0.4.1, pour l'avis RUSTSEC-2026-0620).

Il n'est jamais livré. Il a son propre espace de travail et garde **exprès**
l'ancienne version, visée par l'avis, comme référence : il n'entre donc ni
dans le `Cargo.lock` de Kynovara ni dans son `cargo audit`. Pour une prochaine
mise à jour, mettre la version actuelle à la place de l'ancienne et la
candidate à la place de la nouvelle dans `Cargo.toml` (et dans les deux
constantes `ANCIENNE` et `NOUVELLE` de `src/main.rs`).

## Ce qui est comparé

Les deux versions tournent dans le même programme, sur les mêmes entrées. Pour
chaque signature, trois étapes sont comparées séparément (décodage de la clé,
clé d'ordre faible, vérification stricte), pas seulement le verdict final :

1. les 5 vecteurs de la RFC 8032 (§ 7.1) : clés dérivées, signatures produites
   et verdicts ;
2. 391 cas limites construits, à message de 32 octets comme ceux du
   consensus : A et R d'ordre faible (les 14 encodages, dont 6 non
   canoniques) ou d'ordre mixte, avec l'équation de vérification satisfaite ou
   non, S non canonique (S + n·L, S = L, bit 255…), encodages non canoniques
   (y + p) et points hors de la courbe, matrice ZIP-215 ; plus 7 signatures
   sur des messages d'autres longueurs ;
3. toutes les variantes d'un bit (clé, R, S, message) des 34 signatures
   valides des deux premières sections ;
4. des tours pseudo-aléatoires (graine fixe, un générateur par tour : le
   résultat ne dépend pas du nombre de fils) : clé et signature produites par
   les deux bibliothèques (Ed25519 est déterministe : mêmes octets attendus),
   quatre mutations (bit changé, R ou S remplacé, S + n·L, clé ou R plus un
   point d'ordre faible, petit y, signature d'une clé d'ordre mixte), du
   bruit, et les opérations de courbe de la vérification comparées
   directement (décompression, ordre faible, absence de torsion, réduction
   modulo L, S canonique, double multiplication [k](−A) + [S]B,
   multiplication par la base).

Le programme affiche chaque différence et finit en erreur s'il en voit une.
Il affiche aussi une empreinte SHA-256 de tous les verdicts : elle doit être la
même quelle que soit la façon de compiler `curve25519-dalek`.

## Lancer

Avec Docker (aucune dépendance C++ : l'image Rust officielle suffit), depuis
la racine du dépôt :

```sh
docker run --rm -v "$PWD:/depot:ro" rust:1.97-slim-trixie sh -c \
  'cp -r /depot/outils/differentiel-ed25519 /tmp/d && cd /tmp/d && cargo run --release -- --iterations 1000000'
```

Sous Git Bash (Windows), préfixer la commande de `MSYS_NO_PATHCONV=1`.
Options : `--iterations N` (200 000 par défaut), `--graine G`, `--fils F`
(tous les cœurs par défaut), `--exporter FICHIER`.

`curve25519-dalek` choisit son code de calcul à la compilation et à
l'exécution ; chaque façon se teste avec `RUSTFLAGS` (ajouter
`-e RUSTFLAGS='…'` à `docker run`) :

| Code de calcul | `RUSTFLAGS` |
|---|---|
| par défaut : AVX2 si le processeur l'a, sinon série | (rien) |
| série 64 bits | `--cfg curve25519_dalek_backend="serial"` |
| série 32 bits | `--cfg curve25519_dalek_backend="serial" --cfg curve25519_dalek_bits="32"` |
| fiat-crypto (arithmétique prouvée en Coq) | `--cfg curve25519_dalek_backend="fiat"` |
| compilation native | `-C target-cpu=native --cfg curve25519_dalek_backend="simd"` |

**AVX-512.** Sans la fonctionnalité `precomputed-tables` (configuration de
Kynovara), `curve25519-dalek` 5.1.0 ne sait pas compiler son code AVX-512
IFMA : dans `vartime_triple_base.rs`, l'import IFMA de
`BASEPOINT_ODD_LOOKUP_TABLE` n'est pas réservé à cette fonctionnalité,
contrairement à l'import AVX2. `--cfg curve25519_dalek_backend="avx512"`, ou
`-C target-cpu=native` sur un processeur AVX-512 IFMA, échoue donc à la
compilation (pour Kynovara aussi : il faut alors forcer
`--cfg curve25519_dalek_backend="simd"`). Pour essayer ce code quand même,
activer `precomputed-tables` (courbes) et `fast` (ed25519-dalek) sur les deux
versions dans `Cargo.toml`.

## Résultats du 30 novembre 2026

AMD Ryzen 9 7900X (AVX2, AVX-512 IFMA et VL), Docker (Linux), Rust 1.97.0,
`--iterations 1000000`, graine par défaut : 5 vecteurs RFC 8032, 391 cas
limites (22 valides), 7 autres longueurs, 50 296 variantes d'un bit, puis
6 000 000 de signatures aléatoires (1 077 735 valides) et 9 000 000
d'opérations de courbe. **Aucune différence**, et la même empreinte des
6 050 699 verdicts,
`c2b7103c39f304d6e8c5d0a557f275a749314051322c029d0ca685265fec980b`, dans les
huit configurations :

| Configuration | Code de 4.1.3 | Code de 5.1.0 |
|---|---|---|
| par défaut | AVX2 | AVX2 |
| série 64 bits | série u64 | série u64 |
| série 32 bits | série u32 | série u32 |
| fiat-crypto | fiat u64 | fiat u64 |
| native, `simd` forcé | AVX2 (code natif) | AVX2 (code natif) |
| tables précalculées, par défaut | AVX2 + tables | AVX2 + tables |
| tables précalculées, `avx512` forcé | AVX2 + tables | AVX-512 IFMA + tables |
| tables précalculées, native | AVX2 + tables | AVX-512 IFMA + tables |

Seules les cinq premières sont des configurations possibles de Kynovara.

**Limite.** La même campagne avec `curve25519-dalek` 5.0.0 (avec tables, code
AVX-512 IFMA, celui de l'avis) ne trouve pas non plus de différence : le
bogue de la 5.0.0 ne se déclenche que sur des entrées précises, qu'un tirage
aléatoire n'atteint pas. Ce banc d'essai montre l'égalité sur ce qu'il essaie,
pas sur toutes les entrées possibles ; d'où aussi la relecture des sources
décrite dans [AUDIT.md](../../AUDIT.md) (version 0.4.1).

## Fichier des cas limites

`--exporter FICHIER` écrit les 391 cas limites avec le verdict de l'ancienne
version (contrôlé contre la nouvelle) :
[crates/kynovara-core/tests/donnees/signatures-ed25519.txt](../../crates/kynovara-core/tests/donnees/signatures-ed25519.txt),
lu par le test permanent `crates/kynovara-core/tests/signatures_ed25519.rs`.
Ce fichier ne doit changer que si la construction des cas change, jamais à
cause d'une mise à jour des bibliothèques : ses verdicts sont la règle.
