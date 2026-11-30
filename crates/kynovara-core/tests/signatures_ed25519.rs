//! Règle de signature figée (docs/SPECIFICATION.md, § 4). Les verdicts de
//! `verify_signature` et les signatures produites ne doivent jamais changer,
//! quelle que soit la version des bibliothèques Ed25519 : un nœud qui
//! jugerait une seule signature autrement que les autres quitterait la
//! chaîne.
//!
//! Les cas limites (`donnees/signatures-ed25519.txt`) ont été construits et
//! jugés le 30 novembre 2026 par `outils/differentiel-ed25519` avec
//! ed25519-dalek 2.2.0 / curve25519-dalek 4.1.3, la version d'avant
//! ed25519-dalek 3.0.0 / curve25519-dalek 5.1.0 ; l'outil a vérifié que la
//! nouvelle version rend exactement les mêmes verdicts.
#![allow(clippy::unwrap_used)]

use kynovara_core::checkpoint::{Checkpoint, Delegation, Revocation};
use kynovara_core::crypto::{KeyPair, PublicKey, Signature, verify_signature};
use kynovara_core::encode::{Decode, Encode};
use kynovara_core::hash::Hash256;
use kynovara_core::hex;
use kynovara_core::params::{REGTEST, REGTEST_CHECKPOINT_SECRET};
use std::collections::HashSet;

const DONNEES: &str = include_str!("donnees/signatures-ed25519.txt");

struct Cas {
    valide: bool,
    cle: PublicKey,
    signature: Signature,
    message: [u8; 32],
    description: String,
}

fn cas() -> Vec<Cas> {
    DONNEES
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| {
            let mut champs = l.splitn(5, ' ');
            let mut suivant = || champs.next().unwrap();
            let valide = match suivant() {
                "1" => true,
                "0" => false,
                v => panic!("verdict illisible : {v}"),
            };
            Cas {
                valide,
                cle: PublicKey(hex::decode_array(suivant()).unwrap()),
                signature: Signature(hex::decode_array(suivant()).unwrap()),
                message: hex::decode_array(suivant()).unwrap(),
                description: suivant().to_string(),
            }
        })
        .collect()
}

#[test]
fn les_cas_limites_gardent_leur_verdict() {
    let cas = cas();
    // Signatures honnêtes, clés d'ordre mixte dont l'équation sans cofacteur
    // est satisfaite (k·T = 0, ou R = r·B − T avec k·T = T) : acceptées.
    // Tout le reste (A ou R d'ordre faible, R d'ordre mixte, S non canonique,
    // encodages non canoniques ou hors de la courbe, matrice ZIP-215) : refusé.
    assert_eq!(cas.len(), 391);
    assert_eq!(cas.iter().filter(|c| c.valide).count(), 22);
    let changes: Vec<&str> = cas
        .iter()
        .filter(|c| verify_signature(&c.cle, &c.message, &c.signature) != c.valide)
        .map(|c| c.description.as_str())
        .collect();
    assert!(changes.is_empty(), "verdicts changés : {changes:#?}");
}

#[test]
fn toute_variante_d_un_bit_d_une_signature_valide_est_refusee() {
    for c in cas().iter().filter(|c| c.valide) {
        for bit in 0..256 {
            let mut cle = c.cle;
            cle.0[bit / 8] ^= 1 << (bit % 8);
            assert!(!verify_signature(&cle, &c.message, &c.signature), "{} : bit {bit} de la clé", c.description);
            let mut message = c.message;
            message[bit / 8] ^= 1 << (bit % 8);
            assert!(!verify_signature(&c.cle, &message, &c.signature), "{} : bit {bit} du message", c.description);
        }
        for bit in 0..512 {
            let mut signature = c.signature;
            signature.0[bit / 8] ^= 1 << (bit % 8);
            assert!(!verify_signature(&c.cle, &c.message, &signature), "{} : bit {bit} de la signature", c.description);
        }
    }
}

/// Délégation, point de contrôle délégué, point de la clé maîtresse et
/// révocation signés par la clé maîtresse du regtest (secret public), relevés
/// le 30 novembre 2026 avec ed25519-dalek 2.2.0. Ed25519 est déterministe :
/// la bibliothèque doit reproduire exactement ces octets, et les accepter.
const DELEGATION: &str = concat!(
    "0d7550754e0800a5d237eef5826035766b9b3e5a15868a940ab289958788e3b020fd000000000000",
    "09fb677147efb174f63183c4f60d58c6dfa2cc8a3911d31c5da33fb6a481813680cb7f50126d0349f614b889a22c58d8d52a4c7d552f6db16e85eb9f2c206b0c",
);
const POINT_DELEGUE: &str = concat!(
    "d204000000000000",
    "00000000000000000000000000000000000000000000000000000000c0ffee01",
    "01",
    "0d7550754e0800a5d237eef5826035766b9b3e5a15868a940ab289958788e3b020fd000000000000",
    "09fb677147efb174f63183c4f60d58c6dfa2cc8a3911d31c5da33fb6a481813680cb7f50126d0349f614b889a22c58d8d52a4c7d552f6db16e85eb9f2c206b0c",
    "1e5a5bbb8b366d26da211d753cf36e633fbc023c9b02a77dc2132296dc6853d8365414bfd5155ceaaba7388f4273e489646b51016007a80af4f90b9bc9edfc0e",
);
const POINT_MAITRE: &str = concat!(
    "d304000000000000",
    "00000000000000000000000000000000000000000000000000000000c0ffee01",
    "00",
    "340673915b8715bb567cffb130188af9abc41f4d6b6ef7cfe904eb5635e5c7b83071d5044e13cd9538d0d9b891073a40fcba356a28b2af91e11cb69001837402",
);
const REVOCATION: &str = concat!(
    "0d7550754e0800a5d237eef5826035766b9b3e5a15868a940ab289958788e3b0",
    "2559f7d2d1e57fd49548358ac9137f4c6aef8d75b5fbca167024c6fb4ad69447066f02716e116a3639ee334dc951e7d9234bd523ca5a103e6fb94d3041a0e80f",
);

#[test]
fn les_signatures_de_points_de_controle_sont_reproduites_et_acceptees() {
    let genese = REGTEST.genesis.hash.unwrap();
    let maitresse = KeyPair::from_secret_bytes(&REGTEST_CHECKPOINT_SECRET);
    let signataire = KeyPair::from_secret_bytes(&[0x5a; 32]);
    let bloc = Hash256::from_hex_const("00000000000000000000000000000000000000000000000000000000c0ffee01");
    let delegation = Delegation::new(&maitresse, &genese, signataire.public_key(), 64_800);
    let produits = [
        hex::encode(&delegation.to_bytes()),
        hex::encode(&Checkpoint::sign_delegate(&signataire, delegation, &genese, 1_234, bloc).to_bytes()),
        hex::encode(&Checkpoint::sign_master(&maitresse, &genese, 1_235, bloc).to_bytes()),
        hex::encode(&Revocation::new(&maitresse, &genese, signataire.public_key()).to_bytes()),
    ];
    let figes = [DELEGATION, POINT_DELEGUE, POINT_MAITRE, REVOCATION];
    assert!(produits == figes, "signatures produites changées : {produits:#?}");

    // Les octets figés, relus, se vérifient toujours.
    let master = REGTEST.checkpoint_master.unwrap();
    assert!(Delegation::from_bytes(&hex::decode(DELEGATION).unwrap()).unwrap().verify(&master, &genese));
    for point in [POINT_DELEGUE, POINT_MAITRE] {
        let point = Checkpoint::from_bytes(&hex::decode(point).unwrap()).unwrap();
        assert_eq!(point.verify(&REGTEST, &genese, &HashSet::new()), Ok(()));
    }
    assert_eq!(Revocation::from_bytes(&hex::decode(REVOCATION).unwrap()).unwrap().verify(&REGTEST, &genese), Ok(()));
}
