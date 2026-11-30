//! Signatures Ed25519 et empreintes de clés publiques.
//!
//! Règle de consensus : une signature est valide si et seulement si
//! `ed25519_dalek::VerifyingKey::verify_strict` l'accepte et que la clé
//! publique n'est pas « faible » (d'ordre faible). La vérification stricte
//! refuse les signatures non canoniques : un tiers ne peut donc pas modifier
//! une signature valide pour en fabriquer une autre (non-malléabilité).
//!
//! Bibliothèque : ed25519-dalek 3.0.0 sur curve25519-dalek 5.1.0 depuis la
//! 0.4.1 (2.2.0 sur 4.1.3 auparavant). Les deux rendent les mêmes verdicts :
//! `tests/signatures_ed25519.rs` les fige, docs/SPECIFICATION.md (§ 4)
//! détaille la règle.

use crate::hash::{tagged_hash, tags};
use crate::hex;
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use std::fmt;

/// Taille d'une clé publique Ed25519.
pub const PUBLIC_KEY_SIZE: usize = 32;
/// Taille d'une signature Ed25519.
pub const SIGNATURE_SIZE: usize = 64;
/// Taille de l'empreinte d'une clé publique (contenu d'une adresse).
pub const PUBKEY_HASH_SIZE: usize = 20;

/// Clé publique Ed25519 (32 octets, non validée tant qu'on ne vérifie pas
/// une signature avec).
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PublicKey(pub [u8; PUBLIC_KEY_SIZE]);

impl PublicKey {
    /// Empreinte de la clé : les 20 premiers octets du hachage étiqueté.
    pub fn pubkey_hash(&self) -> PubKeyHash {
        let h = tagged_hash(tags::PUBKEY_HASH, &[&self.0]);
        let mut out = [0u8; PUBKEY_HASH_SIZE];
        out.copy_from_slice(&h.0[..PUBKEY_HASH_SIZE]);
        PubKeyHash(out)
    }

    pub fn to_hex(&self) -> String {
        hex::encode(&self.0)
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PublicKey({})", self.to_hex())
    }
}

/// Signature Ed25519 (64 octets).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Signature(pub [u8; SIGNATURE_SIZE]);

impl fmt::Debug for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Signature({})", hex::encode(&self.0))
    }
}

/// Empreinte de clé publique : c'est ce que contient une adresse et ce que
/// « verrouille » une sortie de transaction.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct PubKeyHash(pub [u8; PUBKEY_HASH_SIZE]);

impl PubKeyHash {
    pub fn to_hex(&self) -> String {
        hex::encode(&self.0)
    }
}

impl fmt::Debug for PubKeyHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PubKeyHash({})", self.to_hex())
    }
}

impl fmt::Display for PubKeyHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

/// Vérifie une signature (règle de consensus, voir la documentation du module).
pub fn verify_signature(public_key: &PublicKey, message: &[u8; 32], signature: &Signature) -> bool {
    let Ok(key) = VerifyingKey::from_bytes(&public_key.0) else {
        return false;
    };
    if key.is_weak() {
        return false;
    }
    let sig = ed25519_dalek::Signature::from_bytes(&signature.0);
    key.verify_strict(message, &sig).is_ok()
}

/// La clé publique est-elle un point Ed25519 utilisable (décodable, non faible) ?
pub fn is_valid_public_key(public_key: &PublicKey) -> bool {
    VerifyingKey::from_bytes(&public_key.0).is_ok_and(|k| !k.is_weak())
}

/// Paire de clés. La clé secrète est effacée de la mémoire à la destruction.
pub struct KeyPair {
    signing: SigningKey,
}

impl KeyPair {
    /// Construit une paire de clés à partir d'une clé secrète de 32 octets
    /// (graine Ed25519 au sens de la RFC 8032).
    pub fn from_secret_bytes(secret: &[u8; 32]) -> Self {
        KeyPair { signing: SigningKey::from_bytes(secret) }
    }

    pub fn public_key(&self) -> PublicKey {
        PublicKey(self.signing.verifying_key().to_bytes())
    }

    /// Signe un message de 32 octets (une empreinte de signature de transaction).
    pub fn sign(&self, message: &[u8; 32]) -> Signature {
        Signature(self.signing.sign(message).to_bytes())
    }
}

impl fmt::Debug for KeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyPair").field("public_key", &self.public_key()).field("secret", &"<masquée>").finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 8032, section 7.1, les cinq vecteurs : (clé secrète, clé publique,
    // message, signature).
    const RFC8032: [(&str, &str, &str, &str); 5] = [
        (
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            "",
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        ),
        (
            "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
            "72",
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        ),
        (
            "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
            "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
            "af82",
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
        ),
        (
            "f5e5767cf153319517630f226876b86c8160cc583bc013744c6bf255f5cc0ee5",
            "278117fc144c72340f67d0f2316e8386ceffbf2b2428c9c51fef7c597f1d426e",
            MESSAGE_1024,
            "0aab4c900501b3e24d7cdf4663326a3a87df5e4843b2cbdb67cbf6e460fec350aa5371b1508f9f4528ecea23c436d94b5e8fcd4f681e30a6ac00a9704a188a03",
        ),
        (
            "833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42",
            "ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf",
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
            "dc2a4459e7369633a52b1bf277839a00201009a3efbf3ecb69bea2186c26b58909351fc9ac90b3ecfdfbc7c66431e0303dca179c138ac17ad9bef1177331a704",
        ),
    ];

    // Message de 1 023 octets du vecteur « TEST 1024 ».
    const MESSAGE_1024: &str = concat!(
        "08b8b2b733424243760fe426a4b54908632110a66c2f6591eabd3345e3e4eb98fa6e264bf09efe12ee50f8f54e9f77b1",
        "e355f6c50544e23fb1433ddf73be84d879de7c0046dc4996d9e773f4bc9efe5738829adb26c81b37c93a1b270b20329d",
        "658675fc6ea534e0810a4432826bf58c941efb65d57a338bbd2e26640f89ffbc1a858efcb8550ee3a5e1998bd177e93a",
        "7363c344fe6b199ee5d02e82d522c4feba15452f80288a821a579116ec6dad2b3b310da903401aa62100ab5d1a36553e",
        "06203b33890cc9b832f79ef80560ccb9a39ce767967ed628c6ad573cb116dbefefd75499da96bd68a8a97b928a8bbc10",
        "3b6621fcde2beca1231d206be6cd9ec7aff6f6c94fcd7204ed3455c68c83f4a41da4af2b74ef5c53f1d8ac70bdcb7ed1",
        "85ce81bd84359d44254d95629e9855a94a7c1958d1f8ada5d0532ed8a5aa3fb2d17ba70eb6248e594e1a2297acbbb39d",
        "502f1a8c6eb6f1ce22b3de1a1f40cc24554119a831a9aad6079cad88425de6bde1a9187ebb6092cf67bf2b13fd65f270",
        "88d78b7e883c8759d2c4f5c65adb7553878ad575f9fad878e80a0c9ba63bcbcc2732e69485bbc9c90bfbd62481d9089b",
        "eccf80cfe2df16a2cf65bd92dd597b0707e0917af48bbb75fed413d238f5555a7a569d80c3414a8d0859dc65a46128ba",
        "b27af87a71314f318c782b23ebfe808b82b0ce26401d2e22f04d83d1255dc51addd3b75a2b1ae0784504df543af8969b",
        "e3ea7082ff7fc9888c144da2af58429ec96031dbcad3dad9af0dcbaaaf268cb8fcffead94f3c7ca495e056a9b47acdb7",
        "51fb73e666c6c655ade8297297d07ad1ba5e43f1bca32301651339e22904cc8c42f58c30c04aafdb038dda0847dd988d",
        "cda6f3bfd15c4b4c4525004aa06eeff8ca61783aacec57fb3d1f92b0fe2fd1a85f6724517b65e614ad6808d6f6ee34df",
        "f7310fdc82aebfd904b01e1dc54b2927094b2db68d6f903b68401adebf5a7e08d78ff4ef5d63653a65040cf9bfd4aca7",
        "984a74d37145986780fc0b16ac451649de6188a7dbdf191f64b5fc5e2ab47b57f7f7276cd419c17a3ca8e1b939ae49e4",
        "88acba6b965610b5480109c8b17b80e1b7b750dfc7598d5d5011fd2dcc5600a32ef5b52a1ecc820e308aa342721aac09",
        "43bf6686b64b2579376504ccc493d97e6aed3fb0f9cd71a43dd497f01f17c0e2cb3797aa2a2f256656168e6c496afc5f",
        "b93246f6b1116398a346f1a641f3b041e989f7914f90cc2c7fff357876e506b50d334ba77c225bc307ba537152f3f161",
        "0e4eafe595f6d9d90d11faa933a15ef1369546868a7f3a45a96768d40fd9d03412c091c6315cf4fde7cb68606937380d",
        "b2eaaa707b4c4185c32eddcdd306705e4dc1ffc872eeee475a64dfac86aba41c0618983f8741c5ef68d3a101e8a3b8ca",
        "c60c905c15fc910840b94c00a0b9d0",
    );

    #[test]
    fn rfc8032_vectors() {
        for (sk, pk, msg, sig) in RFC8032 {
            let signing = SigningKey::from_bytes(&hex::decode_array(sk).unwrap());
            let msg = hex::decode(msg).unwrap();
            assert_eq!(hex::encode(&signing.verifying_key().to_bytes()), pk);
            assert_eq!(hex::encode(&signing.sign(&msg).to_bytes()), sig);
            // La règle de consensus les accepte (vérifiée ici sur des messages
            // de toute longueur, et non seulement de 32 octets).
            let key = VerifyingKey::from_bytes(&hex::decode_array(pk).unwrap()).unwrap();
            assert!(!key.is_weak());
            let sig = ed25519_dalek::Signature::from_bytes(&hex::decode_array(sig).unwrap());
            assert!(key.verify_strict(&msg, &sig).is_ok());
        }
    }

    #[test]
    fn sign_and_verify() {
        let kp = KeyPair::from_secret_bytes(&[7u8; 32]);
        let msg = [42u8; 32];
        let sig = kp.sign(&msg);
        assert!(verify_signature(&kp.public_key(), &msg, &sig));
        // Mauvais message, mauvaise clé, signature altérée.
        assert!(!verify_signature(&kp.public_key(), &[43u8; 32], &sig));
        let other = KeyPair::from_secret_bytes(&[8u8; 32]);
        assert!(!verify_signature(&other.public_key(), &msg, &sig));
        let mut bad = sig;
        bad.0[10] ^= 1;
        assert!(!verify_signature(&kp.public_key(), &msg, &bad));
    }

    #[test]
    fn non_canonical_s_is_rejected() {
        // S + L (ordre du groupe) donne une signature « malléable » que la
        // vérification stricte doit refuser.
        const L: [u8; 32] = [
            0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
        ];
        let kp = KeyPair::from_secret_bytes(&[9u8; 32]);
        let msg = [1u8; 32];
        let sig = kp.sign(&msg);
        let mut s = [0u8; 32];
        s.copy_from_slice(&sig.0[32..]);
        // Addition petit-boutiste s + L.
        let mut carry = 0u16;
        for i in 0..32 {
            let v = u16::from(s[i]) + u16::from(L[i]) + carry;
            s[i] = v as u8;
            carry = v >> 8;
        }
        let mut malleated = sig;
        malleated.0[32..].copy_from_slice(&s);
        assert!(!verify_signature(&kp.public_key(), &msg, &malleated));
    }

    #[test]
    fn weak_public_key_is_rejected() {
        // L'identité du groupe (point d'ordre 1) : n'importe quelle signature
        // de la forme (R = identité, S = 0) « vérifierait » sans contrôle.
        let mut identity = [0u8; 32];
        identity[0] = 1;
        let mut sig = [0u8; 64];
        sig[0] = 1;
        assert!(!verify_signature(&PublicKey(identity), &[0u8; 32], &Signature(sig)));
        // Octets qui ne décodent pas en point valide.
        assert!(!verify_signature(&PublicKey([0xff; 32]), &[0u8; 32], &Signature([0; 64])));
    }

    #[test]
    fn pubkey_hash_is_stable() {
        let kp = KeyPair::from_secret_bytes(&[3u8; 32]);
        assert_eq!(kp.public_key().pubkey_hash(), kp.public_key().pubkey_hash());
        let other = KeyPair::from_secret_bytes(&[4u8; 32]);
        assert_ne!(kp.public_key().pubkey_hash(), other.public_key().pubkey_hash());
    }
}
