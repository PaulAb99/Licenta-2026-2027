use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("invalid base64 encoding: {0}")]
    Base64(#[from] base64::DecodeError),
    #[error("invalid Ed25519 key or signature bytes")]
    InvalidKeyOrSignature,
    #[error("Ed25519 signature verification failed")]
    VerificationFailed,
    #[error("replay or out-of-order sequence detected (got {got}, last accepted {last})")]
    ReplaySequence { got: u64, last: u64 },
}

/// Wire envelope carrying exact UTF-8 payload bytes + detached Ed25519 signature,
/// preventing cross-language JSON canonicalization drift between Rust and Go.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedEnvelope {
    pub payload_b64: String,
    pub signature_ed25519: String,
}

pub struct EdgeKeypair {
    signing_key: SigningKey,
}

impl EdgeKeypair {
    pub fn from_secret_bytes(secret: &[u8; 32]) -> Self {
        Self {
            signing_key: SigningKey::from_bytes(secret),
        }
    }

    pub fn public_key_base64(&self) -> String {
        BASE64.encode(self.signing_key.verifying_key().to_bytes())
    }

    pub fn sign_base64(&self, message: &[u8]) -> String {
        let sig: Signature = self.signing_key.sign(message);
        BASE64.encode(sig.to_bytes())
    }

    pub fn verifier(&self) -> EdgeVerifier {
        EdgeVerifier {
            verifying_key: self.signing_key.verifying_key(),
        }
    }
}

#[derive(Clone)]
pub struct EdgeVerifier {
    verifying_key: VerifyingKey,
}

impl EdgeVerifier {
    pub fn from_public_base64(b64: &str) -> Result<Self, CryptoError> {
        let raw = BASE64.decode(b64)?;
        let arr: [u8; 32] = raw
            .try_into()
            .map_err(|_| CryptoError::InvalidKeyOrSignature)?;
        let vk = VerifyingKey::from_bytes(&arr)
            .map_err(|_| CryptoError::InvalidKeyOrSignature)?;
        Ok(Self { verifying_key: vk })
    }

    pub fn verify_base64(&self, message: &[u8], signature_b64: &str) -> Result<(), CryptoError> {
        let raw = BASE64.decode(signature_b64)?;
        let sig =
            Signature::from_slice(&raw).map_err(|_| CryptoError::InvalidKeyOrSignature)?;
        self.verifying_key
            .verify_strict(message, &sig)
            .map_err(|_| CryptoError::VerificationFailed)
    }
}

pub fn sign_envelope(kp: &EdgeKeypair, raw_payload: &[u8]) -> SignedEnvelope {
    SignedEnvelope {
        payload_b64: BASE64.encode(raw_payload),
        signature_ed25519: kp.sign_base64(raw_payload),
    }
}

pub fn verify_envelope(
    env: &SignedEnvelope,
    verifier: &EdgeVerifier,
) -> Result<Vec<u8>, CryptoError> {
    let payload = BASE64.decode(&env.payload_b64)?;
    verifier.verify_base64(&payload, &env.signature_ed25519)?;
    Ok(payload)
}

/// Strictly monotonic sequence tracker preventing replay of valid signed policies or events.
#[derive(Debug, Default, Clone)]
pub struct MonotonicSeqGuard {
    last_seq: u64,
}

impl MonotonicSeqGuard {
    pub fn new(initial_seq: u64) -> Self {
        Self {
            last_seq: initial_seq,
        }
    }

    pub fn accept(&mut self, incoming_seq: u64) -> Result<(), CryptoError> {
        if incoming_seq <= self.last_seq {
            return Err(CryptoError::ReplaySequence {
                got: incoming_seq,
                last: self.last_seq,
            });
        }
        self.last_seq = incoming_seq;
        Ok(())
    }

    pub fn last_seq(&self) -> u64 {
        self.last_seq
    }
}

/// Computes lowercase hex SHA-256 digest for ROI JPEG and pre-event MP4 artifacts.
pub fn sha256_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_hex_matches_known_empty_vector() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn signed_envelope_round_trip_and_tamper_detection() {
        let kp = EdgeKeypair::from_secret_bytes(&[9u8; 32]);
        let verifier = kp.verifier();
        let raw = br#"{"policy_id":"pol_01","value":1.0}"#;
        let env = sign_envelope(&kp, raw);
        let verified = verify_envelope(&env, &verifier).unwrap();
        assert_eq!(verified, raw);

        let mut tampered = env.clone();
        tampered.payload_b64 = BASE64.encode(br#"{"policy_id":"pol_01","value":2.0}"#);
        assert!(matches!(
            verify_envelope(&tampered, &verifier),
            Err(CryptoError::VerificationFailed)
        ));
    }

    #[test]
    fn golden_signed_event_envelope_fixture_verifies() {
        #[derive(Deserialize)]
        struct Golden {
            public_key_b64: String,
            envelope: SignedEnvelope,
        }
        let raw_fixture = include_str!("../../../tests/fixtures/signed_event_envelope.json");
        let golden: Golden = serde_json::from_str(raw_fixture).unwrap();
        let kp = EdgeKeypair::from_secret_bytes(&[7u8; 32]);
        assert_eq!(golden.public_key_b64, kp.public_key_base64());

        let verifier = EdgeVerifier::from_public_base64(&golden.public_key_b64).unwrap();
        let payload = verify_envelope(&golden.envelope, &verifier).unwrap();
        let evt: crate::event::EdgeEvent = serde_json::from_slice(&payload).unwrap();
        assert_eq!(evt.event_id, "evt_golden_0001");
        assert_eq!(evt.detections[0].bbox_norm, [0.0, 0.25, 1.0, 0.9]);
    }
}
