//! Clés, adresses et signatures figées : une phrase de 24 mots doit toujours
//! donner les mêmes clés publiques, les mêmes adresses et les mêmes
//! signatures, quelle que soit la version des bibliothèques Ed25519. Les
//! valeurs ci-dessous ont été relevées le 30 novembre 2026 avec
//! ed25519-dalek 2.2.0 / curve25519-dalek 4.1.3, avant le passage à
//! ed25519-dalek 3.0.0 / curve25519-dalek 5.1.0.
#![allow(clippy::unwrap_used)]

use kynovara_core::hex;
use kynovara_core::params::Network;
use kynovara_wallet::bip39;
use kynovara_wallet::wallet::{Branch, Wallet, checkpoint_master_key};
use std::fmt::Write as _;

/// Phrases publiques des vecteurs de test de BIP-39 (entropie 0x00… et 0x7f…).
const PHRASES: [&str; 2] = [
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon \
     abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art",
    "legal winner thank year wave sausage worth useful legal winner thank year wave \
     sausage worth useful legal winner thank year wave sausage worth title",
];

/// Message signé : 32 octets, comme une empreinte de signature de transaction.
const MESSAGE: [u8; 32] = [0x4b; 32];

/// Relevé attendu : pour chaque phrase et chaque réseau, les adresses de
/// réception 0 et 1 et de monnaie 0, puis la clé publique de réception 0, la
/// signature de `MESSAGE` par cette clé et la clé maîtresse des points de
/// contrôle dérivée de la même phrase.
const ATTENDU: &str = "\
0 mainnet adresses kyn1q2akzt9jddsnqsckmuhetjtxd5ktgfsxhw5rd7s kyn1qnds7t9qr6sku9d8gpvz8kfk2hf5nm3nfadc2rx kyn1qu39l8lchzw85v5jz9a69d94hspzapydtxp3lde
0 mainnet cle 8f0786e240593440eaa5384a459ed2e337169f3e8f081eb43e7e6a6e9f38ca19 signature 46261b1b9a5e35b6aea73f0d9ff6096673e09cd84bd949754ef412b280747c37b1dc142ced6ddd947617048afa0d7e83db9384e23fbf988072f489a080bee708 maitresse ea93908e200a87fe27a3ad6bdf98c7bcb48b8ed18c0cb31d7c2017846099f680
0 testnet adresses tkyn1q0clxpdch8kggevvp7lletw983th6duuaekmacl tkyn1qhjgattg7npuq5s659xjymk46kc7azexms0d0m5 tkyn1qaaljqsl8tjfg7rg4vggf9hep822vv4fh2azvf0
0 testnet cle 811b322f9c28877bf9f543a8e8db1f3c4fd45a6ccc6cadf315499893d49b8299 signature 63136ba2fe068eb2b079205281f8a4a997376a7384d89bdb04e56f67a6142f96f3804b6a95525dfb01abd05e173cf723dd20bb0f0e7985c79d16a49cf510dd08 maitresse 9533fcc53a4f515ef6e668d258af74b7adc602a23288aebb728220b3898dbb1f
0 regtest adresses rkyn1q0clxpdch8kggevvp7lletw983th6duuau668gp rkyn1qhjgattg7npuq5s659xjymk46kc7azexm4rv4t2 rkyn1qaaljqsl8tjfg7rg4vggf9hep822vv4fh03rke3
0 regtest cle 811b322f9c28877bf9f543a8e8db1f3c4fd45a6ccc6cadf315499893d49b8299 signature 63136ba2fe068eb2b079205281f8a4a997376a7384d89bdb04e56f67a6142f96f3804b6a95525dfb01abd05e173cf723dd20bb0f0e7985c79d16a49cf510dd08 maitresse 9533fcc53a4f515ef6e668d258af74b7adc602a23288aebb728220b3898dbb1f
1 mainnet adresses kyn1qufj7n9uqfqp4x7e2q6yn8azq5j4hkvv7x6mfkx kyn1qvvwxctqt9x84wez3q26wkvhpdpja0wx8n8xa99 kyn1q9lc8txp2kam37swhx6v8pgy2hxcc38e04nvwvj
1 mainnet cle 782bcf364ac9dc87e60acaab66068607d60c6625e71857048569fdb4dfcf5fed signature 0e5a4bfba30d2322a50eef548e7def8cac026ff1138a5f001f838bc7205cb0840782be18207989ac5ed84392b3a4f50f29a4ba1022af0c7c5f8b37079e6e550a maitresse 065390608852fb24134fba177289269a1775c6e328915ccff9a2db7db345a541
1 testnet adresses tkyn1qj5wtnp39rfe0u03fhq4ctjqfagd9v7mvrtuk6d tkyn1qamgga9l4j53vxtq99k3fu9shlmt84mfet8kl7l tkyn1q4chv6hwrhqggmrzy2nlx4mv3zpeytnsfhrgvyl
1 testnet cle 5b7d67b7cf62d36df38c9546dc1c2563af9738b77f1744de13f8c8164a1eb5f5 signature 9cf94c940616f86b943d61d71286ac2d88887cfb79cfe411bf6f79bcb9fec38a09128c8860cc6bf129dea64d7dcf322ab94b7f40564a34a673cb422d22ab0709 maitresse 370d98756cce62dda093f918674a46de52040d539f0699baa029ce51604891fe
1 regtest adresses rkyn1qj5wtnp39rfe0u03fhq4ctjqfagd9v7mvx8av2n rkyn1qamgga9l4j53vxtq99k3fu9shlmt84mfewth9wp rkyn1q4chv6hwrhqggmrzy2nlx4mv3zpeytnsfj0fk5p
1 regtest cle 5b7d67b7cf62d36df38c9546dc1c2563af9738b77f1744de13f8c8164a1eb5f5 signature 9cf94c940616f86b943d61d71286ac2d88887cfb79cfe411bf6f79bcb9fec38a09128c8860cc6bf129dea64d7dcf322ab94b7f40564a34a673cb422d22ab0709 maitresse 370d98756cce62dda093f918674a46de52040d539f0699baa029ce51604891fe
";

fn releve() -> String {
    let mut out = String::new();
    for (i, phrase) in PHRASES.iter().enumerate() {
        let entropie = bip39::words_to_entropy(phrase).unwrap();
        assert_eq!(bip39::entropy_to_words(&entropie).join(" "), bip39::normalize(phrase).as_str());
        for reseau in Network::ALL {
            let w = Wallet::from_entropy(reseau, &entropie, 0, 0);
            let adresse = |branche, index| w.address(branche, index).encode();
            let _ = writeln!(
                out,
                "{i} {reseau} adresses {} {} {}",
                adresse(Branch::Receive, 0),
                adresse(Branch::Receive, 1),
                adresse(Branch::Change, 0)
            );
            let cle = w.key(Branch::Receive, 0);
            let _ = writeln!(
                out,
                "{i} {reseau} cle {} signature {} maitresse {}",
                cle.public_key().to_hex(),
                hex::encode(&cle.sign(&MESSAGE).0),
                checkpoint_master_key(reseau, &entropie).public_key().to_hex()
            );
        }
    }
    out
}

#[test]
fn les_24_mots_donnent_toujours_les_memes_cles() {
    let obtenu = releve();
    assert!(obtenu == ATTENDU, "clés, adresses ou signatures changées ; relevé obtenu :\n{obtenu}");
}
