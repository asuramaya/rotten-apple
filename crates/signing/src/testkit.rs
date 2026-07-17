//! Test support: SOFTWARE-EMULATED `sk-ssh-ed25519` credentials.
//!
//! NEVER a production signing path. The trust root pins the operator's real
//! hardware keys; nothing signed by this module verifies against it. What
//! this module provides is the sk WIRE FORMAT (the U2F construction —
//! `sha256(application) || flags || counter || sha256(signed_data)`) driven
//! by a deterministic software ed25519 key, so tests across the workspace
//! (signing itself, staging, anything above) can exercise the
//! hardware-mandatory verifier without hardware on the test box. OpenSSH's
//! `ssh-keygen -Y verify` accepts these signatures too, which is what makes
//! the cross-oracle tests possible.

use std::path::{Path, PathBuf};

use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256, Sha512};

use crate::sshsig::{
    b64_encode, put_string, ARMOR_BEGIN, ARMOR_END, KT_SK_ED25519, MAGIC, SIG_VERSION,
};

/// A deterministic software stand-in for one sk credential.
pub struct SkTestKey {
    sk: SigningKey,
    application: Vec<u8>,
}

impl SkTestKey {
    /// Deterministic from `seed` — no RNG, stable across runs.
    pub fn new(seed: u8, application: &str) -> Self {
        SkTestKey {
            sk: SigningKey::from_bytes(&[seed; 32]),
            application: application.as_bytes().to_vec(),
        }
    }

    /// The SSH public-key blob (wire format).
    pub fn pubkey_blob(&self) -> Vec<u8> {
        let mut blob = Vec::new();
        put_string(&mut blob, KT_SK_ED25519.as_bytes());
        put_string(&mut blob, self.sk.verifying_key().as_bytes());
        put_string(&mut blob, &self.application);
        blob
    }

    /// A `.pub`-file line: `sk-ssh-ed25519@openssh.com <base64> testkit`.
    pub fn publine(&self) -> String {
        format!("{KT_SK_ED25519} {} testkit", b64_encode(&self.pubkey_blob()))
    }

    /// An armored SSHSIG over `message`, with full control of the sk
    /// authenticator fields. `flags` 0x05 (UP|UV) matches a real touch+PIN.
    pub fn sign_armored(
        &self,
        namespace: &str,
        message: &[u8],
        hash_alg: &str,
        flags: u8,
        counter: u32,
    ) -> String {
        let hashed: Vec<u8> = match hash_alg {
            "sha256" => Sha256::digest(message).to_vec(),
            _ => Sha512::digest(message).to_vec(),
        };
        let mut signed_data = Vec::new();
        signed_data.extend_from_slice(MAGIC);
        put_string(&mut signed_data, namespace.as_bytes());
        put_string(&mut signed_data, b"");
        put_string(&mut signed_data, hash_alg.as_bytes());
        put_string(&mut signed_data, &hashed);

        let mut to_sign = Vec::new();
        to_sign.extend_from_slice(&Sha256::digest(&self.application));
        to_sign.push(flags);
        to_sign.extend_from_slice(&counter.to_be_bytes());
        to_sign.extend_from_slice(&Sha256::digest(&signed_data));
        let sig = self.sk.sign(&to_sign);

        let mut sig_blob = Vec::new();
        put_string(&mut sig_blob, KT_SK_ED25519.as_bytes());
        put_string(&mut sig_blob, &sig.to_bytes());
        sig_blob.push(flags);
        sig_blob.extend_from_slice(&counter.to_be_bytes());

        let mut whole = Vec::new();
        whole.extend_from_slice(MAGIC);
        whole.extend_from_slice(&SIG_VERSION.to_be_bytes());
        put_string(&mut whole, &self.pubkey_blob());
        put_string(&mut whole, namespace.as_bytes());
        put_string(&mut whole, b"");
        put_string(&mut whole, hash_alg.as_bytes());
        put_string(&mut whole, &sig_blob);

        let b64 = b64_encode(&whole);
        let wrapped: String = b64
            .as_bytes()
            .chunks(70)
            .map(|c| std::str::from_utf8(c).expect("base64 is ascii"))
            .collect::<Vec<_>>()
            .join("\n");
        format!("{ARMOR_BEGIN}\n{wrapped}\n{ARMOR_END}\n")
    }

    /// Sign the bytes of `message_path` (sha512, flags 0x05, counter 1) and
    /// write `<message_path>.sig` beside it — the ssh-keygen convention.
    pub fn sign_file(&self, namespace: &str, message_path: &Path) -> std::io::Result<PathBuf> {
        let message = std::fs::read(message_path)?;
        let armored = self.sign_armored(namespace, &message, "sha512", 0x05, 1);
        let sig_path = PathBuf::from(format!("{}.sig", message_path.display()));
        std::fs::write(&sig_path, armored)?;
        Ok(sig_path)
    }
}
