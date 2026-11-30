//! Banc d'essai différentiel de la règle de signature de Kynovara.
//!
//! Règle de consensus (docs/SPECIFICATION.md, § 4) : une signature est valide
//! si et seulement si la clé publique se décode, n'est pas d'ordre faible et
//! que `VerifyingKey::verify_strict` accepte la signature. Ce programme
//! applique cette règle avec l'ancienne bibliothèque (ed25519-dalek 2.2.0 sur
//! curve25519-dalek 4.1.3) et avec la nouvelle (ed25519-dalek 3.0.0 sur
//! curve25519-dalek 5.1.0), sur les mêmes entrées, et compare les trois
//! étapes séparément (décodage de la clé, ordre faible, vérification stricte),
//! pas seulement le verdict final :
//!
//! 1. vecteurs de la RFC 8032 (§ 7.1) : clés, signatures produites, verdicts ;
//! 2. cas limites construits : A et R d'ordre faible ou mixte, encodages non
//!    canoniques, S non canonique, points hors de la courbe, avec l'équation
//!    de vérification satisfaite ou non ;
//! 3. toutes les variantes d'un bit (clé, R, S, message) des signatures
//!    valides des sections 1 et 2 ;
//! 4. des entrées pseudo-aléatoires (graine fixe) : clés et signatures
//!    produites par les deux bibliothèques (mêmes octets attendus, Ed25519
//!    est déterministe), mutations, bruit, et les opérations de courbe sur
//!    lesquelles repose la vérification (décompression, ordre faible,
//!    réduction modulo L, double multiplication, multiplication par la base).
//!
//! Le programme affiche chaque différence et finit en erreur s'il en a vu une
//! seule. Il affiche aussi une
//! empreinte SHA-256 des verdicts : elle doit être la même quelle que soit la
//! façon de compiler (choix du code de calcul de curve25519-dalek, voir
//! README.md). `--exporter FICHIER` écrit les cas limites à message de
//! 32 octets (ceux de la règle de consensus) avec leur verdict, pour le test
//! permanent de `kynovara-core`.
//!
//! Usage : `cargo run --release -- [--iterations N] [--graine G] [--fils F] [--exporter FICHIER]`

use std::fmt::Write as _;
use std::process::ExitCode;

use ancien::Signer as _;
use nouveau::Signer as _;
use sha2::{Digest, Sha256, Sha512};

use ancienne_courbe::constants::EIGHT_TORSION as T4;
use ancienne_courbe::edwards::{CompressedEdwardsY as Y4, EdwardsPoint as P4};
use ancienne_courbe::scalar::Scalar as S4;
use ancienne_courbe::traits::IsIdentity as _;
use nouvelle_courbe::edwards::{CompressedEdwardsY as Y5, EdwardsPoint as P5};
use nouvelle_courbe::scalar::Scalar as S5;

const ANCIENNE: &str = "ed25519-dalek 2.2.0 / curve25519-dalek 4.1.3";
const NOUVELLE: &str = "ed25519-dalek 3.0.0 / curve25519-dalek 5.1.0";

/// Ordre L du groupe, petit-boutiste.
const L: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
];

// ---------------------------------------------------------------------------
// Verdicts et bilan
// ---------------------------------------------------------------------------

/// Les trois étapes de la règle, comparées séparément.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Verdict {
    decodee: bool,
    faible: bool,
    stricte: bool,
}

impl Verdict {
    const ILLISIBLE: Verdict = Verdict { decodee: false, faible: false, stricte: false };

    /// Verdict de la règle de consensus.
    fn valide(self) -> bool {
        self.decodee && !self.faible && self.stricte
    }

    fn octet(self) -> u8 {
        u8::from(self.decodee) | (u8::from(self.faible) << 1) | (u8::from(self.stricte) << 2)
    }
}

fn verdict_ancien(pk: &[u8; 32], sig: &[u8; 64], msg: &[u8]) -> Verdict {
    match ancien::VerifyingKey::from_bytes(pk) {
        Err(_) => Verdict::ILLISIBLE,
        Ok(cle) => Verdict {
            decodee: true,
            faible: cle.is_weak(),
            stricte: cle.verify_strict(msg, &ancien::Signature::from_bytes(sig)).is_ok(),
        },
    }
}

fn verdict_nouveau(pk: &[u8; 32], sig: &[u8; 64], msg: &[u8]) -> Verdict {
    match nouveau::VerifyingKey::from_bytes(pk) {
        Err(_) => Verdict::ILLISIBLE,
        Ok(cle) => Verdict {
            decodee: true,
            faible: cle.is_weak(),
            stricte: cle.verify_strict(msg, &nouveau::Signature::from_bytes(sig)).is_ok(),
        },
    }
}

#[derive(Default)]
struct Bilan {
    /// Signatures vérifiées par les deux bibliothèques.
    cas: u64,
    /// Dont valides (selon l'ancienne bibliothèque).
    valides: u64,
    /// Autres comparaisons (clés, signatures produites, opérations de courbe).
    operations: u64,
    differences: u64,
    /// Verdicts de l'ancienne bibliothèque, dans l'ordre (empreinte finale).
    verdicts: Vec<u8>,
}

impl Bilan {
    fn comparer(&mut self, quoi: &str, pk: &[u8; 32], sig: &[u8; 64], msg: &[u8]) -> Verdict {
        let a = verdict_ancien(pk, sig, msg);
        let n = verdict_nouveau(pk, sig, msg);
        self.cas += 1;
        self.verdicts.push(a.octet());
        if a.valide() {
            self.valides += 1;
        }
        if a != n {
            self.differences += 1;
            eprintln!(
                "DIFFÉRENCE ({quoi}) : ancienne {a:?}, nouvelle {n:?}\n  clé {}\n  signature {}\n  message {}",
                hex(pk),
                hex(sig),
                hex(msg)
            );
        }
        a
    }

    fn egal<T: PartialEq + std::fmt::Debug>(&mut self, quoi: &str, ancienne: T, nouvelle: T) {
        self.operations += 1;
        if ancienne != nouvelle {
            self.differences += 1;
            eprintln!("DIFFÉRENCE ({quoi}) : ancienne {ancienne:?}, nouvelle {nouvelle:?}");
        }
    }

    fn ajouter(&mut self, autre: Bilan) {
        self.cas += autre.cas;
        self.valides += autre.valides;
        self.operations += autre.operations;
        self.differences += autre.differences;
        self.verdicts.extend_from_slice(&autre.verdicts);
    }
}

// ---------------------------------------------------------------------------
// Outils
// ---------------------------------------------------------------------------

fn hex(octets: &[u8]) -> String {
    let mut s = String::with_capacity(octets.len() * 2);
    for o in octets {
        let _ = write!(s, "{o:02x}");
    }
    s
}

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "hexadécimal de longueur impaire");
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hexadécimal")).collect()
}

fn tableau<const N: usize>(octets: &[u8]) -> [u8; N] {
    octets.try_into().expect("longueur")
}

/// Générateur pseudo-aléatoire SplitMix64 : reproductible, sans dépendance.
struct Alea(u64);

impl Alea {
    fn new(graine: u64, flux: u64) -> Self {
        let mut a = Alea(graine ^ flux.wrapping_mul(0xD1B5_4A32_D192_ED03));
        a.u64();
        a
    }

    fn u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn sous(&mut self, n: usize) -> usize {
        (self.u64() % n as u64) as usize
    }

    fn remplir(&mut self, octets: &mut [u8]) {
        for morceau in octets.chunks_mut(8) {
            let v = self.u64().to_le_bytes();
            morceau.copy_from_slice(&v[..morceau.len()]);
        }
    }

    fn octets<const N: usize>(&mut self) -> [u8; N] {
        let mut o = [0u8; N];
        self.remplir(&mut o);
        o
    }

    fn vecteur(&mut self, n: usize) -> Vec<u8> {
        let mut v = vec![0u8; n];
        self.remplir(&mut v);
        v
    }
}

fn sha512(parties: &[&[u8]]) -> [u8; 64] {
    let mut h = Sha512::new();
    for p in parties {
        h.update(p);
    }
    tableau(&h.finalize())
}

/// Scalaire déterministe tiré d'une étiquette.
fn scalaire(etiquette: &str, i: u64) -> S4 {
    S4::from_bytes_mod_order_wide(&sha512(&[b"scalaire", etiquette.as_bytes(), &i.to_le_bytes()]))
}

/// Message déterministe de 32 octets (longueur des messages de consensus).
fn message(etiquette: &str, i: u64) -> Vec<u8> {
    sha512(&[b"message", etiquette.as_bytes(), &i.to_le_bytes()])[..32].to_vec()
}

fn encoder(p: &P4) -> [u8; 32] {
    p.compress().to_bytes()
}

fn decoder(e: &[u8; 32]) -> Option<P4> {
    Y4(*e).decompress()
}

fn base(s: &S4) -> P4 {
    P4::mul_base(s)
}

/// Défi k = SHA-512(R ‖ A ‖ M) mod L (RFC 8032, § 5.1.7), sur les octets
/// tels qu'ils figurent dans la signature et la clé.
fn defi(r: &[u8; 32], a: &[u8; 32], m: &[u8]) -> S4 {
    S4::from_bytes_mod_order_wide(&sha512(&[r, a, m]))
}

/// Signature « brute » : R d'encodage donné et S = r + k·a, pour une clé
/// d'encodage `a_enc` dont la partie d'ordre premier est a·B (la clé peut
/// contenir en plus une composante d'ordre faible, que S ne compense pas).
fn signer_brut(a_enc: &[u8; 32], a: &S4, r_enc: &[u8; 32], r: &S4, m: &[u8]) -> [u8; 64] {
    let k = defi(r_enc, a_enc, m);
    let s = *r + k * *a;
    let mut sig = [0u8; 64];
    sig[..32].copy_from_slice(r_enc);
    sig[32..].copy_from_slice(s.as_bytes());
    sig
}

/// s + n·L sur 256 bits, ou `None` si le résultat déborde.
fn ajouter_l(s: &[u8; 32], n: u8) -> Option<[u8; 32]> {
    let mut out = *s;
    for _ in 0..n {
        let mut retenue = 0u16;
        for i in 0..32 {
            let v = u16::from(out[i]) + u16::from(L[i]) + retenue;
            out[i] = v as u8;
            retenue = v >> 8;
        }
        if retenue != 0 {
            return None;
        }
    }
    Some(out)
}

/// Encodage de y + p (p = 2²⁵⁵ − 19) pour y < 19 : la seule façon d'écrire y
/// de manière non réduite sur 255 bits.
fn y_plus_p(y: u8, signe: bool) -> [u8; 32] {
    let mut e = [0xff; 32];
    e[0] = 0xed + y;
    e[31] = 0x7f | (u8::from(signe) << 7);
    e
}

fn y_petit(y: u8, signe: bool) -> [u8; 32] {
    let mut e = [0u8; 32];
    e[0] = y;
    e[31] = u8::from(signe) << 7;
    e
}

/// Ordre d'un point d'ordre faible (1, 2, 4 ou 8).
fn ordre(t: &P4) -> u32 {
    let mut q = *t;
    let mut n = 1;
    while !q.is_identity() {
        q += t;
        n += 1;
    }
    n
}

/// Les 14 encodages des 8 points d'ordre faible : 8 canoniques et 6 non
/// canoniques (y + p, ou x = 0 avec le bit de signe à 1), comme dans ZIP-215.
fn encodages_ordre_faible() -> Vec<[u8; 32]> {
    let mut candidats = Vec::new();
    for t in T4.iter() {
        let e = encoder(t);
        candidats.push(e);
        let mut f = e;
        f[31] ^= 0x80;
        candidats.push(f);
    }
    for y in 0..19 {
        for s in [false, true] {
            candidats.push(y_petit(y, s));
            candidats.push(y_plus_p(y, s));
        }
    }
    let mut out: Vec<[u8; 32]> = Vec::new();
    for e in candidats {
        if decoder(&e).is_some_and(|p| p.is_small_order()) && !out.contains(&e) {
            out.push(e);
        }
    }
    assert_eq!(out.len(), 14, "encodages d'ordre faible");
    out
}

/// Nom lisible d'un encodage d'ordre faible : « T3 » ou « T3 non canonique ».
fn nom_faible(e: &[u8; 32]) -> String {
    let p = decoder(e).expect("point d'ordre faible");
    let t = T4.iter().position(|t| *t == p).expect("point de torsion");
    if encoder(&p) == *e { format!("T{t}") } else { format!("T{t} non canonique") }
}

fn chercher<T>(mut f: impl FnMut(u64) -> Option<T>) -> T {
    (0..100_000).find_map(&mut f).expect("cas introuvable")
}

// ---------------------------------------------------------------------------
// 1. RFC 8032
// ---------------------------------------------------------------------------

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

/// (nom, clé secrète, clé publique, message, signature) : RFC 8032, § 7.1.
const RFC8032: [(&str, &str, &str, &str, &str); 5] = [
    (
        "TEST 1",
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        "",
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    ),
    (
        "TEST 2",
        "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        "72",
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    ),
    (
        "TEST 3",
        "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
        "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
        "af82",
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
    ),
    (
        "TEST 1024",
        "f5e5767cf153319517630f226876b86c8160cc583bc013744c6bf255f5cc0ee5",
        "278117fc144c72340f67d0f2316e8386ceffbf2b2428c9c51fef7c597f1d426e",
        MESSAGE_1024,
        "0aab4c900501b3e24d7cdf4663326a3a87df5e4843b2cbdb67cbf6e460fec350aa5371b1508f9f4528ecea23c436d94b5e8fcd4f681e30a6ac00a9704a188a03",
    ),
    (
        "TEST SHA(abc)",
        "833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42",
        "ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf",
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
        "dc2a4459e7369633a52b1bf277839a00201009a3efbf3ecb69bea2186c26b58909351fc9ac90b3ecfdfbc7c66431e0303dca179c138ac17ad9bef1177331a704",
    ),
];

struct Cas {
    libelle: String,
    pk: [u8; 32],
    sig: [u8; 64],
    msg: Vec<u8>,
}

impl Cas {
    fn new(libelle: impl Into<String>, pk: [u8; 32], sig: [u8; 64], msg: Vec<u8>) -> Self {
        Cas { libelle: libelle.into(), pk, sig, msg }
    }
}

/// Vérifie les vecteurs de la RFC 8032 avec les deux bibliothèques et les
/// renvoie comme cas (pour les variantes d'un bit).
fn rfc8032(bilan: &mut Bilan) -> Vec<Cas> {
    let mut out = Vec::new();
    for (nom, secret, public, msg, sig) in RFC8032 {
        let secret: [u8; 32] = tableau(&unhex(secret));
        let (public, msg, sig): ([u8; 32], Vec<u8>, [u8; 64]) =
            (tableau(&unhex(public)), unhex(msg), tableau(&unhex(sig)));
        let ska = ancien::SigningKey::from_bytes(&secret);
        let skn = nouveau::SigningKey::from_bytes(&secret);
        bilan.egal(nom, public, ska.verifying_key().to_bytes());
        bilan.egal(nom, public, skn.verifying_key().to_bytes());
        bilan.egal(nom, sig, ska.sign(&msg).to_bytes());
        bilan.egal(nom, sig, skn.sign(&msg).to_bytes());
        let v = bilan.comparer(nom, &public, &sig, &msg);
        bilan.egal(nom, true, v.valide());
        out.push(Cas::new(format!("RFC 8032, {nom}"), public, sig, msg));
    }
    out
}

// ---------------------------------------------------------------------------
// 2. Cas limites
// ---------------------------------------------------------------------------

/// Cas limites construits avec l'ancienne bibliothèque (la référence). Tous
/// les messages font 32 octets, comme ceux de la règle de consensus.
fn cas_limites() -> Vec<Cas> {
    let mut v: Vec<Cas> = Vec::new();
    let faibles = encodages_ordre_faible();

    // Signatures honnêtes : construites à la main, puis par la bibliothèque.
    for i in 0..4 {
        let a = scalaire("a", i);
        let a_enc = encoder(&base(&a));
        let r = scalaire("r", i);
        let r_enc = encoder(&base(&r));
        let m = message("honnête", i);
        v.push(Cas::new(format!("honnête : A = a{i}·B, R = r·B"), a_enc, signer_brut(&a_enc, &a, &r_enc, &r, &m), m));
    }
    for i in 0..4u8 {
        let secret: [u8; 32] = tableau(&sha512(&[b"graine", &[i]])[..32]);
        let sk = ancien::SigningKey::from_bytes(&secret);
        let m = message("bibliothèque", u64::from(i));
        let sig = sk.sign(&m).to_bytes();
        v.push(Cas::new("honnête : signée par la bibliothèque (RFC 8032)", sk.verifying_key().to_bytes(), sig, m));
    }

    let a = scalaire("a", 0);
    let a_pt = base(&a);
    let a_enc = encoder(&a_pt);
    let honnete = v[0].sig;
    let m0 = v[0].msg.clone();

    // A d'ordre mixte (A = a·B + T) : sans cofacteur, la signature n'est
    // valide que si k·T = 0. Une vérification avec cofacteur l'accepterait
    // toujours.
    for (t, tt) in T4.iter().enumerate().skip(1) {
        let cle = encoder(&(a_pt + tt));
        let m = message("A mixte", t as u64);
        for (voulu, nom) in [(true, "k·T = 0, équation satisfaite"), (false, "k·T ≠ 0, équation fausse")] {
            let (r, r_enc) = chercher(|i| {
                let r = scalaire("r A mixte", ((t as u64) << 32) | i);
                let r_enc = encoder(&base(&r));
                ((tt * defi(&r_enc, &cle, &m)).is_identity() == voulu).then_some((r, r_enc))
            });
            let sig = signer_brut(&cle, &a, &r_enc, &r, &m);
            v.push(Cas::new(format!("A d'ordre mixte (a·B + T{t}, ordre {}) : {nom}", ordre(tt)), cle, sig, m.clone()));
        }
    }

    // R d'ordre mixte (R = r·B + T) avec S = r + k·a : faux sans cofacteur
    // (r·B ≠ R), vrai avec cofacteur.
    for (t, tt) in T4.iter().enumerate().skip(1) {
        let r = scalaire("r R mixte", t as u64);
        let r_enc = encoder(&(base(&r) + tt));
        let m = message("R mixte", t as u64);
        let sig = signer_brut(&a_enc, &a, &r_enc, &r, &m);
        v.push(Cas::new(format!("R d'ordre mixte (r·B + T{t}) : vrai avec cofacteur seulement"), a_enc, sig, m));
    }

    // A et R d'ordre mixte : R = r·B − T, A = a·B + T ; l'équation sans
    // cofacteur est satisfaite si k·T = T.
    for (t, tt) in T4.iter().enumerate().skip(1) {
        let cle = encoder(&(a_pt + tt));
        let m = message("A et R mixtes", t as u64);
        for (voulu, nom) in [(true, "k·T = T, équation satisfaite"), (false, "k·T ≠ T, équation fausse")] {
            let (r, r_enc) = chercher(|i| {
                let r = scalaire("r A et R mixtes", ((t as u64) << 32) | i);
                let r_enc = encoder(&(base(&r) - tt));
                ((tt * defi(&r_enc, &cle, &m) == *tt) == voulu).then_some((r, r_enc))
            });
            let sig = signer_brut(&cle, &a, &r_enc, &r, &m);
            v.push(Cas::new(format!("A et R d'ordre mixte (T{t}) : {nom}"), cle, sig, m.clone()));
        }
    }

    // A d'ordre faible (14 encodages), équation satisfaite (a = 0, S = r,
    // k·T = 0) : seul le refus des clés faibles l'écarte.
    for (j, e) in faibles.iter().enumerate() {
        let tt = decoder(e).expect("point d'ordre faible");
        let m = message("A faible", j as u64);
        let (r, r_enc) = chercher(|i| {
            let r = scalaire("r A faible", ((j as u64) << 32) | i);
            let r_enc = encoder(&base(&r));
            (tt * defi(&r_enc, e, &m)).is_identity().then_some((r, r_enc))
        });
        let sig = signer_brut(e, &S4::ZERO, &r_enc, &r, &m);
        v.push(Cas::new(format!("A d'ordre faible ({}) : équation satisfaite", nom_faible(e)), *e, sig, m));
    }

    // R = identité (r = 0, S = k·a) avec une clé honnête : équation satisfaite.
    let identite = faibles[0];
    let m = message("R identité", 0);
    let sig = signer_brut(&a_enc, &a, &identite, &S4::ZERO, &m);
    v.push(Cas::new("R = identité, clé honnête : équation satisfaite", a_enc, sig, m));

    // R d'ordre faible (14 encodages) avec A = a·B + T1 : S = k·a donne
    // [S]B − [k]A = −k·T1, égal au point R une fois sur 8.
    let t1 = T4[1];
    let cle = encoder(&(a_pt + t1));
    for (j, e) in faibles.iter().enumerate() {
        let r_pt = decoder(e).expect("point d'ordre faible");
        let m = chercher(|i| {
            let m = message("R faible", ((j as u64) << 32) | i);
            (-(t1 * defi(e, &cle, &m)) == r_pt).then_some(m)
        });
        let sig = signer_brut(&cle, &a, e, &S4::ZERO, &m);
        v.push(Cas::new(
            format!("R d'ordre faible ({}), A = a·B + T1 : équation satisfaite", nom_faible(e)),
            cle,
            sig,
            m,
        ));
    }

    // Variantes de S d'une signature honnête.
    let s0: [u8; 32] = tableau(&honnete[32..]);
    let mut variantes: Vec<(String, [u8; 32])> = Vec::new();
    for n in 1..=15u8 {
        if let Some(s) = ajouter_l(&s0, n) {
            variantes.push((format!("S + {n}·L (non canonique)"), s));
        }
    }
    let mut l_moins_1 = L;
    l_moins_1[0] -= 1;
    let mut bit_255 = s0;
    bit_255[31] |= 0x80;
    variantes.push(("S = L".into(), L));
    variantes.push(("S = L − 1".into(), l_moins_1));
    variantes.push(("S = 0".into(), [0; 32]));
    variantes.push(("S avec le bit 255 à 1".into(), bit_255));
    variantes.push(("S = 2²⁵⁶ − 1".into(), [0xff; 32]));
    for (nom, s) in variantes {
        let mut sig = honnete;
        sig[32..].copy_from_slice(&s);
        v.push(Cas::new(format!("signature honnête, {nom}"), a_enc, sig, m0.clone()));
    }

    // Points de grand ordre à petit y : encodages canoniques et non
    // canoniques (y + p), comme clé et comme R.
    for y in 0..19 {
        for signe in [false, true] {
            let canon = y_petit(y, signe);
            if decoder(&canon).is_none_or(|p| p.is_small_order()) {
                continue;
            }
            let non_canon = y_plus_p(y, signe);
            for (e, quoi) in [(canon, "canonique"), (non_canon, "non canonique (y + p)")] {
                v.push(Cas::new(
                    format!("A à petit y ({y}, signe {}) {quoi}", u8::from(signe)),
                    e,
                    honnete,
                    m0.clone(),
                ));
                let mut sig = honnete;
                sig[..32].copy_from_slice(&e);
                v.push(Cas::new(
                    format!("R à petit y ({y}, signe {}) {quoi}", u8::from(signe)),
                    a_enc,
                    sig,
                    m0.clone(),
                ));
            }
        }
    }

    // Encodages hors de la courbe.
    let mut hors = 0;
    for y in 2..=255u8 {
        let e = y_petit(y, false);
        if decoder(&e).is_some() {
            continue;
        }
        v.push(Cas::new(format!("A hors de la courbe (y = {y})"), e, honnete, m0.clone()));
        let mut sig = honnete;
        sig[..32].copy_from_slice(&e);
        v.push(Cas::new(format!("R hors de la courbe (y = {y})"), a_enc, sig, m0.clone()));
        hors += 1;
        if hors == 3 {
            break;
        }
    }

    // Signes inversés, autre message.
    let mut moins_a = a_enc;
    moins_a[31] ^= 0x80;
    v.push(Cas::new("signature honnête, clé −A (bit de signe inversé)", moins_a, honnete, m0.clone()));
    let mut sig = honnete;
    sig[31] ^= 0x80;
    v.push(Cas::new("signature honnête, −R (bit de signe inversé)", a_enc, sig, m0.clone()));
    v.push(Cas::new("signature honnête, autre message", a_enc, honnete, message("honnête", 1)));

    // Matrice ZIP-215 : A et R parmi les 14 encodages d'ordre faible, S = 0.
    let m = message("ZIP-215", 0);
    for ea in &faibles {
        for er in &faibles {
            let mut sig = [0u8; 64];
            sig[..32].copy_from_slice(er);
            v.push(Cas::new(
                format!("ZIP-215 : A = {}, R = {}, S = 0", nom_faible(ea), nom_faible(er)),
                *ea,
                sig,
                m.clone(),
            ));
        }
    }
    for er in &faibles {
        let mut sig = [0u8; 64];
        sig[..32].copy_from_slice(er);
        v.push(Cas::new(format!("clé honnête, R = {}, S = 0", nom_faible(er)), a_enc, sig, m.clone()));
    }
    v
}

/// Signatures honnêtes sur des messages d'autres longueurs (la vérification
/// de la bibliothèque, au-delà des 32 octets du consensus).
fn autres_longueurs() -> Vec<Cas> {
    let mut v = Vec::new();
    for (i, n) in [0usize, 1, 31, 33, 64, 100, 1000].into_iter().enumerate() {
        let secret: [u8; 32] = tableau(&sha512(&[b"longueur", &[i as u8]])[..32]);
        let sk = ancien::SigningKey::from_bytes(&secret);
        let m: Vec<u8> = (0..n).map(|j| (j * 7 + i) as u8).collect();
        let sig = sk.sign(&m).to_bytes();
        v.push(Cas::new(format!("honnête, message de {n} octets"), sk.verifying_key().to_bytes(), sig, m));
    }
    v
}

// ---------------------------------------------------------------------------
// 3. Variantes d'un bit
// ---------------------------------------------------------------------------

fn variantes_d_un_bit(bilan: &mut Bilan, bases: &[&Cas]) {
    for c in bases {
        for bit in 0..256 {
            let mut pk = c.pk;
            pk[bit / 8] ^= 1 << (bit % 8);
            bilan.comparer("un bit de la clé", &pk, &c.sig, &c.msg);
        }
        for bit in 0..512 {
            let mut sig = c.sig;
            sig[bit / 8] ^= 1 << (bit % 8);
            bilan.comparer("un bit de la signature", &c.pk, &sig, &c.msg);
        }
        for bit in 0..c.msg.len() * 8 {
            let mut msg = c.msg.clone();
            msg[bit / 8] ^= 1 << (bit % 8);
            bilan.comparer("un bit du message", &c.pk, &c.sig, &msg);
        }
    }
}

// ---------------------------------------------------------------------------
// 4. Entrées pseudo-aléatoires
// ---------------------------------------------------------------------------

fn r_de(sig: &[u8; 64]) -> [u8; 32] {
    tableau(&sig[..32])
}

fn s_de(sig: &[u8; 64]) -> [u8; 32] {
    tableau(&sig[32..])
}

fn muter(alea: &mut Alea, pk: &[u8; 32], sig: &[u8; 64], msg: &[u8]) -> ([u8; 32], [u8; 64], Vec<u8>) {
    let (mut p, mut s, mut m) = (*pk, *sig, msg.to_vec());
    match alea.sous(11) {
        0 => {
            let bit = alea.sous(256 + 512 + m.len() * 8);
            if bit < 256 {
                p[bit / 8] ^= 1 << (bit % 8);
            } else if bit < 768 {
                s[(bit - 256) / 8] ^= 1 << (bit % 8);
            } else {
                m[(bit - 768) / 8] ^= 1 << (bit % 8);
            }
        }
        1 => s[..32].copy_from_slice(&alea.octets::<32>()),
        2 => s[32..].copy_from_slice(&alea.octets::<32>()),
        3 => s[32..].copy_from_slice(S4::from_bytes_mod_order(alea.octets()).as_bytes()),
        4 => {
            if let Some(x) = ajouter_l(&s_de(&s), 1 + alea.sous(15) as u8) {
                s[32..].copy_from_slice(&x);
            }
        }
        5 => p = alea.octets(),
        6 => {
            if let Some(q) = decoder(&p) {
                p = encoder(&(q + T4[1 + alea.sous(7)]));
            }
        }
        7 => {
            if let Some(q) = decoder(&r_de(&s)) {
                s[..32].copy_from_slice(&encoder(&(q + T4[1 + alea.sous(7)])));
            }
        }
        8 => {
            let y = alea.sous(19) as u8;
            let signe = alea.sous(2) == 1;
            let e = if alea.sous(2) == 0 { y_petit(y, signe) } else { y_plus_p(y, signe) };
            if alea.sous(2) == 0 {
                p = e;
            } else {
                s[..32].copy_from_slice(&e);
            }
        }
        9 => {
            // Clé d'ordre mixte et signature brute (acceptée si k·T = 0).
            let a = S4::from_bytes_mod_order(alea.octets());
            let cle = encoder(&(base(&a) + T4[1 + alea.sous(7)]));
            let r = S4::from_bytes_mod_order(alea.octets());
            p = cle;
            s = signer_brut(&cle, &a, &encoder(&base(&r)), &r, &m);
        }
        _ => {
            // Clé honnête, R d'ordre mixte et S calculé pour la partie r·B.
            let a = S4::from_bytes_mod_order(alea.octets());
            let cle = encoder(&base(&a));
            let r = S4::from_bytes_mod_order(alea.octets());
            p = cle;
            s = signer_brut(&cle, &a, &encoder(&(base(&r) + T4[1 + alea.sous(7)])), &r, &m);
        }
    }
    (p, s, m)
}

/// Opérations de courbe de la vérification, comparées directement.
fn primitives(bilan: &mut Bilan, alea: &mut Alea) {
    let e: [u8; 32] = match alea.sous(4) {
        0 => {
            let (y, signe) = (alea.sous(19) as u8, alea.sous(2) == 1);
            if alea.sous(2) == 0 { y_petit(y, signe) } else { y_plus_p(y, signe) }
        }
        _ => alea.octets(),
    };
    let (p4, p5) = (Y4(e).decompress(), Y5(e).decompress());
    bilan.egal("décompression", p4.map(|p| p.compress().to_bytes()), p5.map(|p| p.compress().to_bytes()));
    bilan.egal("ordre faible", p4.map(|p| p.is_small_order()), p5.map(|p| p.is_small_order()));
    bilan.egal("sans torsion", p4.map(|p| p.is_torsion_free()), p5.map(|p| p.is_torsion_free()));

    let large: [u8; 64] = alea.octets();
    let (k4, k5) = (S4::from_bytes_mod_order_wide(&large), S5::from_bytes_mod_order_wide(&large));
    bilan.egal("réduction modulo L", k4.to_bytes(), k5.to_bytes());

    let mut brut: [u8; 32] = alea.octets();
    if alea.sous(2) == 0 {
        brut[31] &= 0x1f;
    }
    let c4: Option<S4> = S4::from_canonical_bytes(brut).into();
    let c5: Option<S5> = S5::from_canonical_bytes(brut).into();
    bilan.egal("S canonique", c4.map(|x| x.to_bytes()), c5.map(|x| x.to_bytes()));

    let (a4, a5) = match (p4, p5) {
        (Some(x), Some(y)) => (x, y),
        _ => {
            let x = base(&S4::from_bytes_mod_order(alea.octets()));
            (x, Y5(encoder(&x)).decompress().expect("point valide"))
        }
    };
    let s = S4::from_bytes_mod_order(alea.octets()).to_bytes();
    let (s4, s5) = (S4::from_bytes_mod_order(s), S5::from_bytes_mod_order(s));
    bilan.egal(
        "double multiplication [k](−A) + [S]B",
        P4::vartime_double_scalar_mul_basepoint(&k4, &-a4, &s4).compress().to_bytes(),
        P5::vartime_double_scalar_mul_basepoint(&k5, &-a5, &s5).compress().to_bytes(),
    );
    bilan.egal(
        "multiplication par B",
        P4::mul_base(&s4).compress().to_bytes(),
        P5::mul_base(&s5).compress().to_bytes(),
    );
}

fn tour(bilan: &mut Bilan, alea: &mut Alea) {
    // Clé et signature produites par les deux bibliothèques.
    let secret: [u8; 32] = alea.octets();
    let ska = ancien::SigningKey::from_bytes(&secret);
    let skn = nouveau::SigningKey::from_bytes(&secret);
    let pk = ska.verifying_key().to_bytes();
    bilan.egal("clé publique dérivée", pk, skn.verifying_key().to_bytes());
    let longueur = match alea.sous(8) {
        0 => 0,
        1 => 1,
        2 => 64,
        3 => alea.sous(300),
        _ => 32,
    };
    let msg = alea.vecteur(longueur);
    let sig = ska.sign(&msg).to_bytes();
    bilan.egal("signature produite", sig, skn.sign(&msg).to_bytes());
    bilan.comparer("signature honnête", &pk, &sig, &msg);
    for _ in 0..4 {
        let (p, s, m) = muter(alea, &pk, &sig, &msg);
        bilan.comparer("mutation", &p, &s, &m);
    }
    bilan.comparer("bruit", &alea.octets(), &alea.octets(), &alea.vecteur(32));
    primitives(bilan, alea);
}

fn aleatoire(graine: u64, iterations: u64, fils: u64) -> Bilan {
    let par_fil = iterations.div_ceil(fils.max(1));
    let bilans: Vec<Bilan> = std::thread::scope(|portee| {
        let poignees: Vec<_> = (0..fils)
            .map(|f| {
                portee.spawn(move || {
                    let mut b = Bilan::default();
                    let debut = (f * par_fil).min(iterations);
                    for i in debut..(debut + par_fil).min(iterations) {
                        // Un générateur par tour : résultat indépendant du nombre de fils.
                        tour(&mut b, &mut Alea::new(graine, i));
                    }
                    b
                })
            })
            .collect();
        poignees.into_iter().map(|p| p.join().expect("fil de calcul")).collect()
    });
    let mut total = Bilan::default();
    for b in bilans {
        total.ajouter(b);
    }
    total
}

// ---------------------------------------------------------------------------
// Programme
// ---------------------------------------------------------------------------

fn processeur() -> String {
    #[cfg(target_arch = "x86_64")]
    {
        let oui = |b: bool| if b { "oui" } else { "non" };
        format!(
            "avx2 {}, avx512ifma {}, avx512vl {} ; compilé avec avx512ifma : {}",
            oui(std::arch::is_x86_feature_detected!("avx2")),
            oui(std::arch::is_x86_feature_detected!("avx512ifma")),
            oui(std::arch::is_x86_feature_detected!("avx512vl")),
            oui(cfg!(target_feature = "avx512ifma")),
        )
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        std::env::consts::ARCH.to_string()
    }
}

fn empreinte(verdicts: &[u8]) -> String {
    hex(&Sha256::digest(verdicts))
}

fn ligne(nom: &str, b: &Bilan) {
    println!(
        "{nom} : {} signatures vérifiées ({} valides, {} refusées), {} autres comparaisons, {} différence(s)",
        b.cas,
        b.valides,
        b.cas - b.valides,
        b.operations,
        b.differences
    );
}

fn exporter(chemin: &str, cas: &[Cas], bilan: &Bilan) -> std::io::Result<()> {
    let mut texte = String::new();
    texte.push_str("# Cas limites de la règle de signature de Kynovara (docs/SPECIFICATION.md, § 4).\n");
    texte.push_str("# Produits par outils/differentiel-ed25519 (cargo run --release -- --exporter …).\n");
    let _ = writeln!(texte, "# Verdicts de la règle avec {ANCIENNE}, identiques avec {NOUVELLE}.");
    texte.push_str("# Une ligne par cas : verdict (1 = valide, 0 = refusée), clé publique, signature,\n");
    texte.push_str("# message (32 octets), description.\n");
    for (c, v) in cas.iter().zip(&bilan.verdicts) {
        let valide = (v & 1 != 0) && (v & 2 == 0) && (v & 4 != 0);
        let _ = writeln!(texte, "{} {} {} {} {}", u8::from(valide), hex(&c.pk), hex(&c.sig), hex(&c.msg), c.libelle);
    }
    std::fs::write(chemin, texte)
}

fn main() -> ExitCode {
    let mut iterations: u64 = 200_000;
    let mut graine: u64 = 0x4b59_4e4f_5641_5241; // « KYNOVARA »
    let mut fils: u64 = std::thread::available_parallelism().map_or(1, |n| n.get() as u64);
    let mut export: Option<String> = None;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        let mut valeur = || args.next().unwrap_or_else(|| panic!("valeur manquante après {a}"));
        match a.as_str() {
            "--iterations" => iterations = valeur().parse().expect("--iterations N"),
            "--graine" => graine = valeur().parse().expect("--graine G"),
            "--fils" => fils = valeur().parse().expect("--fils F"),
            "--exporter" => export = Some(valeur()),
            autre => panic!("argument inconnu : {autre}"),
        }
    }

    println!("Banc d'essai différentiel de la règle de signature de Kynovara");
    println!("ancienne : {ANCIENNE}");
    println!("nouvelle : {NOUVELLE}");
    println!("processeur : {}", processeur());

    let mut rfc = Bilan::default();
    let vecteurs = rfc8032(&mut rfc);
    ligne("1. RFC 8032 (5 vecteurs)", &rfc);

    let limites = cas_limites();
    let mut bilan_limites = Bilan::default();
    for c in &limites {
        bilan_limites.comparer(&c.libelle, &c.pk, &c.sig, &c.msg);
    }
    let longueurs = autres_longueurs();
    let mut bilan_longueurs = Bilan::default();
    for c in &longueurs {
        bilan_longueurs.comparer(&c.libelle, &c.pk, &c.sig, &c.msg);
    }
    ligne(&format!("2. Cas limites ({} cas, messages de 32 octets)", limites.len()), &bilan_limites);
    ligne("   Autres longueurs de message", &bilan_longueurs);

    let bases: Vec<&Cas> = vecteurs
        .iter()
        .chain(limites.iter().zip(&bilan_limites.verdicts).filter(|(_, v)| **v == 0b101).map(|(c, _)| c))
        .chain(&longueurs)
        .collect();
    let mut bits = Bilan::default();
    variantes_d_un_bit(&mut bits, &bases);
    ligne(&format!("3. Variantes d'un bit de {} signatures valides", bases.len()), &bits);

    let hasard = aleatoire(graine, iterations, fils);
    ligne(&format!("4. Aléatoire ({iterations} tours, graine {graine})"), &hasard);

    let mut tout = Bilan::default();
    for b in [rfc, bilan_limites, bilan_longueurs, bits, hasard] {
        tout.ajouter(b);
    }
    println!("Empreinte SHA-256 des {} verdicts : {}", tout.verdicts.len(), empreinte(&tout.verdicts));

    if let Some(chemin) = export {
        let mut bilan = Bilan::default();
        for c in &limites {
            bilan.comparer(&c.libelle, &c.pk, &c.sig, &c.msg);
        }
        match exporter(&chemin, &limites, &bilan) {
            Ok(()) => println!("Cas limites écrits dans {chemin}"),
            Err(e) => {
                eprintln!("écriture de {chemin} impossible : {e}");
                return ExitCode::FAILURE;
            }
        }
    }

    if tout.differences == 0 {
        println!("Aucune différence.");
        ExitCode::SUCCESS
    } else {
        println!("{} DIFFÉRENCE(S).", tout.differences);
        ExitCode::FAILURE
    }
}
