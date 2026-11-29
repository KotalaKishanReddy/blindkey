use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    aead::{Aead, KeyInit},
    XChaCha20Poly1305, XNonce,
};
use rand::{rngs::OsRng, RngCore};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Error, Debug)]
pub enum CryptoError {
    #[error("key derivation failed")]
    KdfFailed,
    #[error("encryption failed")]
    EncryptFailed,
    #[error("decryption failed (wrong password or corrupted vault)")]
    DecryptFailed,
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretKeyBytes(pub [u8; 32]);

pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut buf = [0u8; N];
    OsRng.fill_bytes(&mut buf);
    buf
}

/// Derives a 32-byte key from a master password + 16-byte salt using Argon2id.
pub fn derive_key(password: &str, salt: &[u8; 16]) -> Result<SecretKeyBytes, CryptoError> {
    let params = Params::new(19 * 1024, 2, 1, Some(32)).map_err(|_| CryptoError::KdfFailed)?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = [0u8; 32];
    argon2
        .hash_password_into(password.as_bytes(), salt, &mut out)
        .map_err(|_| CryptoError::KdfFailed)?;
    Ok(SecretKeyBytes(out))
}

/// Encrypts plaintext using XChaCha20-Poly1305 with a fresh 24-byte random nonce.
pub fn encrypt(key: &SecretKeyBytes, plaintext: &[u8]) -> Result<([u8; 24], Vec<u8>), CryptoError> {
    let cipher = XChaCha20Poly1305::new((&key.0).into());
    let nonce_bytes: [u8; 24] = random_bytes();
    let nonce = XNonce::from_slice(&nonce_bytes);
    let ciphertext = cipher
        .encrypt(nonce, plaintext)
        .map_err(|_| CryptoError::EncryptFailed)?;
    Ok((nonce_bytes, ciphertext))
}

/// Decrypts ciphertext using XChaCha20-Poly1305.
pub fn decrypt(
    key: &SecretKeyBytes,
    nonce_bytes: &[u8; 24],
    ciphertext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let cipher = XChaCha20Poly1305::new((&key.0).into());
    let nonce = XNonce::from_slice(nonce_bytes);
    cipher
        .decrypt(nonce, ciphertext)
        .map_err(|_| CryptoError::DecryptFailed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_encrypt_decrypt() {
        let salt: [u8; 16] = random_bytes();
        let key = derive_key("y2k-hunter2!", &salt).unwrap();
        let msg = b"sk-live-super-secret-api-key";
        let (nonce, ct) = encrypt(&key, msg).unwrap();
        assert_ne!(ct, msg);
        let pt = decrypt(&key, &nonce, &ct).unwrap();
        assert_eq!(pt, msg);
    }

    #[test]
    fn wrong_password_fails() {
        let salt: [u8; 16] = random_bytes();
        let key1 = derive_key("correct-pass", &salt).unwrap();
        let key2 = derive_key("wrong-pass", &salt).unwrap();
        let (nonce, ct) = encrypt(&key1, b"secret").unwrap();
        assert!(decrypt(&key2, &nonce, &ct).is_err());
    }
}
