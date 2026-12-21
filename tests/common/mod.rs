//! Deterministic synthetic signers for tests and vectors. Every seed here is
//! public; never use these keys for anything real.
#![allow(dead_code)]

use clawd_pq_verifier::{PqPublicKey, SchemeId};
use fn_dsa::{
    sign_key_size, signature_size, vrfy_key_size, CryptoRng, KeyPairGenerator, KeyPairGenerator512,
    RngCore, RngError, SigningKey, SigningKeyStandard, DOMAIN_NONE, FN_DSA_LOGN_512, HASH_ID_RAW,
};
use sha3::{
    digest::{ExtendableOutput, Update, XofReader},
    Shake256, Shake256Reader,
};

pub struct ShakeRng(Shake256Reader);

impl ShakeRng {
    pub fn new(parts: &[&[u8]]) -> Self {
        let mut h = Shake256::default();
        for p in parts {
            h.update(&(p.len() as u64).to_le_bytes());
            h.update(p);
        }
        Self(h.finalize_xof())
    }
    pub fn bytes<const N: usize>(&mut self) -> [u8; N] {
        let mut b = [0u8; N];
        self.0.read(&mut b);
        b
    }
}

impl RngCore for ShakeRng {
    fn next_u32(&mut self) -> u32 {
        u32::from_le_bytes(self.bytes())
    }
    fn next_u64(&mut self) -> u64 {
        u64::from_le_bytes(self.bytes())
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        self.0.read(dest);
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RngError> {
        self.0.read(dest);
        Ok(())
    }
}

impl CryptoRng for ShakeRng {}

pub enum Signer {
    MlDsa44(Box<ml_dsa::SigningKey<ml_dsa::MlDsa44>>),
    SlhSha2(Box<slh_dsa::SigningKey<slh_dsa::Sha2_128s>>),
    SlhShake(Box<slh_dsa::SigningKey<slh_dsa::Shake128s>>),
    Falcon(Vec<u8>, Vec<u8>),
}

impl Signer {
    /// Deterministic synthetic signer for `scheme` from a public test seed.
    pub fn new(scheme: SchemeId, seed: &[u8]) -> Self {
        let mut rng = ShakeRng::new(&[b"pq-verifier-test-keygen", &scheme.to_le_bytes(), seed]);
        match scheme {
            SchemeId::ML_DSA_44 => {
                let s: [u8; 32] = rng.bytes();
                Self::MlDsa44(Box::new(ml_dsa::SigningKey::<ml_dsa::MlDsa44>::from_seed(&s.into())))
            }
            SchemeId::SLH_DSA_SHA2_128S => {
                let s: [u8; 48] = rng.bytes();
                Self::SlhSha2(Box::new(slh_dsa::SigningKey::slh_keygen_internal(
                    &s[0..16],
                    &s[16..32],
                    &s[32..48],
                )))
            }
            SchemeId::SLH_DSA_SHAKE_128S => {
                let s: [u8; 48] = rng.bytes();
                Self::SlhShake(Box::new(slh_dsa::SigningKey::slh_keygen_internal(
                    &s[0..16],
                    &s[16..32],
                    &s[32..48],
                )))
            }
            SchemeId::FN_DSA_512 => {
                let mut sk = vec![0u8; sign_key_size(FN_DSA_LOGN_512)];
                let mut vk = vec![0u8; vrfy_key_size(FN_DSA_LOGN_512)];
                KeyPairGenerator512::default().keygen(FN_DSA_LOGN_512, &mut rng, &mut sk, &mut vk);
                Self::Falcon(sk, vk)
            }
            other => panic!("no test signer for {other:?}"),
        }
    }

    pub fn public(&self) -> PqPublicKey {
        let (scheme, key) = match self {
            Self::MlDsa44(k) => (SchemeId::ML_DSA_44, k.expanded_key().verifying_key().encode().to_vec()),
            Self::SlhSha2(k) => (
                SchemeId::SLH_DSA_SHA2_128S,
                AsRef::<slh_dsa::VerifyingKey<_>>::as_ref(k.as_ref()).to_bytes().to_vec(),
            ),
            Self::SlhShake(k) => (
                SchemeId::SLH_DSA_SHAKE_128S,
                AsRef::<slh_dsa::VerifyingKey<_>>::as_ref(k.as_ref()).to_bytes().to_vec(),
            ),
            Self::Falcon(_, vk) => (SchemeId::FN_DSA_512, vk.clone()),
        };
        PqPublicKey { scheme, key }
    }

    /// Deterministic signature: pure mode, empty context.
    pub fn sign(&self, message: &[u8]) -> Vec<u8> {
        match self {
            Self::MlDsa44(k) => k.expanded_key().sign_deterministic(message, &[]).unwrap().encode().to_vec(),
            Self::SlhSha2(k) => k.try_sign_with_context(message, &[], None).unwrap().to_bytes().to_vec(),
            Self::SlhShake(k) => k.try_sign_with_context(message, &[], None).unwrap().to_bytes().to_vec(),
            Self::Falcon(sk, _) => {
                let mut key = SigningKeyStandard::decode(sk).unwrap();
                let mut rng = ShakeRng::new(&[b"pq-verifier-test-sign", sk, message]);
                let mut sig = vec![0u8; signature_size(FN_DSA_LOGN_512)];
                key.sign(&mut rng, &DOMAIN_NONE, &HASH_ID_RAW, message, &mut sig);
                sig
            }
        }
    }
}
