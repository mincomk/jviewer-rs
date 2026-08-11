//! The two primitives the JViewer protocol needs:
//!
//! * **Blowfish-ECB/NoPadding** — used by `KMCrypt` to encrypt the HID
//!   (keyboard/mouse) payloads when the session is encrypted. Mirrors the
//!   behaviour of `javax.crypto.Cipher` with `"Blowfish/ECB/NoPadding"` and a
//!   key derived from the connection token (zero-padded or truncated to 16
//!   bytes).
//! * **RC4** — used by the SOC video decoder (`Decoder.DecodeRC4_setup` /
//!   `RC4_crypt`) to decrypt the compressed macro-block stream when
//!   `FrameHdr_RC4Enable == 1`.

use blowfish::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use blowfish::Blowfish;

/// A Blowfish-ECB/NoPadding cipher keyed like `KMCrypt` does: the ASCII bytes
/// of the token, zero-padded (or truncated) to exactly 16 bytes.
pub struct KmCrypt {
    cipher: Blowfish,
}

/// Key used by the SOC video decoder when RC4 is enabled.
pub const SOC_RC4_KEY: &[u8] = b"fedcba9876543210";

impl KmCrypt {
    /// Build a cipher from a token string exactly as `KMCrypt.initialize`
    /// does. `mode` is ignored here because Blowfish-ECB encrypt and decrypt
    /// share a single `Blowfish` instance (encrypt/decrypt differ only in the
    /// direction of the single-block operation).
    pub fn new(token: &str) -> Result<Self, &'static str> {
        let mut key = [0u8; 16];
        let bytes = token.as_bytes();
        if bytes.len() >= 16 {
            key.copy_from_slice(&bytes[..16]);
        } else {
            key[..bytes.len()].copy_from_slice(bytes);
        }
        let cipher = Blowfish::new_from_slice(&key)
            .map_err(|_| "invalid Blowfish key length")?;
        Ok(Self { cipher })
    }

    /// Encrypt a block-aligned message (ECB, no padding). Like the Java
    /// `encrypt`, this does NOT pad internally — callers must ensure the input
    /// is a multiple of 8 bytes (the protocol's HID payloads already are, e.g.
    /// 4-byte relative mouse report gets padded to 8 by the report builder).
    pub fn encrypt(&self, block: &mut [u8]) -> Result<(), &'static str> {
        if !block.len().is_multiple_of(8) {
            return Err("Blowfish input must be a multiple of 8 bytes");
        }
        for chunk in block.chunks_exact_mut(8) {
            self.cipher.encrypt_block(chunk.into());
        }
        Ok(())
    }

    /// Decrypt a block-aligned ciphertext (ECB, no padding).
    pub fn decrypt(&self, block: &mut [u8]) -> Result<(), &'static str> {
        if !block.len().is_multiple_of(8) {
            return Err("Blowfish input must be a multiple of 8 bytes");
        }
        for chunk in block.chunks_exact_mut(8) {
            self.cipher.decrypt_block(chunk.into());
        }
        Ok(())
    }

    /// `KMCrypt.pad` — zero-pad an arbitrary buffer up to the next multiple of
    /// 8 bytes. Returns the input unchanged if already aligned.
    pub fn pad(input: &[u8]) -> Vec<u8> {
        let rem = input.len() % 8;
        if rem == 0 {
            input.to_vec()
        } else {
            let mut v = vec![0u8; input.len() + (8 - rem)];
            v[..input.len()].copy_from_slice(input);
            v
        }
    }
}

/// Minimal RC4 stream cipher matching the SOC decoder's usage.
///
/// The Java code expands the (16-byte) key across 256 bytes
/// (`Keys_Expansion`), then does a standard KSA (`DecodeRC4_setup`) and PRGA
/// (`RC4_crypt`), applying the keystream with XOR over the `int[]` word buffer
/// used by the video bit-reader.
#[derive(Clone)]
pub struct Rc4 {
    s: [u32; 256],
    x: u8,
    y: u8,
}

impl Rc4 {
    pub fn new(key: &[u8]) -> Self {
        // Keys_Expansion: repeat the key bytes to fill 256.
        let mut expanded = [0u8; 256];
        for (i, b) in expanded.iter_mut().enumerate() {
            *b = key[i % key.len()];
        }
        let mut s = [0u32; 256];
        for (i, slot) in s.iter_mut().enumerate() {
            *slot = i as u32;
        }
        let mut j: u8 = 0;
        for i in 0..256 {
            let si = s[i];
            j = j.wrapping_add(si as u8).wrapping_add(expanded[i]);
            let sj = s[j as usize];
            s[i] = sj;
            s[j as usize] = si;
        }
        Self { s, x: 0, y: 0 }
    }

    /// Generate `len` keystream bytes (and advance the state).
    pub fn keystream(&mut self, out: &mut [u8]) {
        for o in out.iter_mut() {
            self.x = self.x.wrapping_add(1);
            let sx = self.s[self.x as usize];
            self.y = self.y.wrapping_add(sx as u8);
            let sy = self.s[self.y as usize];
            self.s[self.x as usize] = sy;
            self.s[self.y as usize] = sx;
            *o = self.s[(sx as u8).wrapping_add(sy as u8) as usize] as u8;
        }
    }

    /// In-place XOR a byte slice with the keystream.
    pub fn apply(&mut self, data: &mut [u8]) {
        let mut key = vec![0u8; data.len()];
        self.keystream(&mut key);
        for (d, k) in data.iter_mut().zip(key.iter()) {
            *d ^= *k;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kmcrypt_roundtrip() {
        let c = KmCrypt::new("my-session-token").unwrap();
        let mut msg = [0u8; 8];
        msg.copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
        let orig = msg;
        c.encrypt(&mut msg).unwrap();
        assert_ne!(msg, orig);
        c.decrypt(&mut msg).unwrap();
        assert_eq!(msg, orig);
    }

    #[test]
    fn rc4_known_vector() {
        // RFC 6229 / common RC4 test: key "Key", plaintext "Plaintext"
        let mut rc4 = Rc4::new(b"Key");
        let mut ct = *b"Plaintext";
        rc4.apply(&mut ct);
        assert_eq!(&ct, &[0xBB, 0xF3, 0x16, 0xE8, 0xD9, 0x40, 0xAF, 0x0A, 0xD3]);
    }

    #[test]
    fn kmcrypt_pad() {
        assert_eq!(KmCrypt::pad(&[1, 2, 3, 4, 5, 6, 7, 8]), vec![1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(KmCrypt::pad(&[1, 2, 3]), vec![1, 2, 3, 0, 0, 0, 0, 0]);
    }
}
