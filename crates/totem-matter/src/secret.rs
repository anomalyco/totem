//! Symmetric key material. Every type here wipes itself when dropped and redacts itself in
//! `Debug`, so a key can be logged by accident without leaking.

use core::fmt;

use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::crypto::{hkdf_sha256, Signer};
use crate::crypto::{CryptoError, EcdsaSignature, P256PublicKey, PrivateKey};
use crate::ids::{CompressedFabricId, FabricId};

macro_rules! secret_bytes {
    ($(#[$doc:meta])* $name:ident, $len:expr) => {
        $(#[$doc])*
        #[derive(Clone, Zeroize, ZeroizeOnDrop)]
        pub struct $name([u8; $len]);

        impl $name {
            /// Length in bytes.
            pub const LEN: usize = $len;

            /// Wraps raw key bytes.
            pub const fn from_bytes(bytes: [u8; $len]) -> Self {
                $name(bytes)
            }

            /// Wraps raw key bytes from a slice of exactly [`Self::LEN`] bytes.
            pub fn from_slice(bytes: &[u8]) -> Option<Self> {
                bytes.try_into().ok().map($name)
            }

            /// The key bytes. Callers must not copy them anywhere that outlives the key.
            pub fn expose_secret(&self) -> &[u8; $len] {
                &self.0
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($name), "(<redacted>)"))
            }
        }
    };
}

secret_bytes!(
    /// An AES-128 key (one direction of a secure session).
    Aes128Key,
    16
);
secret_bytes!(
    /// The 16-byte attestation challenge both ends derive with the session keys.
    AttestationChallenge,
    16
);
secret_bytes!(
    /// The SPAKE2+ shared secret `Ke` a PASE handshake ends with.
    PakeKey,
    16
);
secret_bytes!(
    /// An identity protection key (IPK): an epoch key, or the operational group key
    /// derived from one.
    Ipk,
    16
);
secret_bytes!(
    /// The CASE ECDH shared secret: the x-coordinate of the shared P-256 point.
    SharedSecret,
    32
);
secret_bytes!(
    /// A CASE handshake key: `S2K`, `S3K`, `S1RK` or `S2RK`.
    SigmaKey,
    16
);

/// The keys a secure session (PASE or CASE) derives: `I2RKey || R2IKey ||
/// AttestationChallenge = HKDF-SHA256(secret, salt, "SessionKeys", 48)`.
#[derive(Clone, Debug)]
pub struct SessionKeys {
    i2r: Aes128Key,
    r2i: Aes128Key,
    attestation_challenge: AttestationChallenge,
}

impl SessionKeys {
    /// The HKDF info string for session keys.
    pub const INFO: &'static [u8] = b"SessionKeys";

    /// The HKDF info string for keys of a resumed CASE session.
    pub const RESUMPTION_INFO: &'static [u8] = b"SessionResumptionKeys";

    /// Derives the three keys from a shared secret and salt (empty for PASE).
    pub fn derive(secret: &[u8], salt: &[u8]) -> Option<Self> {
        Self::derive_with_info(secret, salt, Self::INFO)
    }

    /// Derives the three keys with an explicit HKDF info string ([`Self::INFO`] for a new
    /// session, [`Self::RESUMPTION_INFO`] for a resumed one).
    pub fn derive_with_info(secret: &[u8], salt: &[u8], info: &[u8]) -> Option<Self> {
        let mut okm = zeroize::Zeroizing::new([0u8; 48]);
        if !hkdf_sha256(salt, secret, info, okm.as_mut()) {
            return None;
        }
        let (i2r, rest) = okm.split_first_chunk::<16>()?;
        let (r2i, rest) = rest.split_first_chunk::<16>()?;
        let challenge = rest.first_chunk::<16>()?;
        Some(SessionKeys {
            i2r: Aes128Key::from_bytes(*i2r),
            r2i: Aes128Key::from_bytes(*r2i),
            attestation_challenge: AttestationChallenge::from_bytes(*challenge),
        })
    }

    /// Builds the keys from parts (fixtures and recorded sessions).
    pub fn from_parts(
        i2r: Aes128Key,
        r2i: Aes128Key,
        attestation_challenge: AttestationChallenge,
    ) -> Self {
        SessionKeys {
            i2r,
            r2i,
            attestation_challenge,
        }
    }

    /// Initiator-to-responder key.
    pub fn i2r(&self) -> &Aes128Key {
        &self.i2r
    }

    /// Responder-to-initiator key.
    pub fn r2i(&self) -> &Aes128Key {
        &self.r2i
    }

    /// The attestation challenge.
    pub fn attestation_challenge(&self) -> &AttestationChallenge {
        &self.attestation_challenge
    }
}

/// The fabric's root CA private key. Signs the RCAC and every NOC; lives in the vault.
#[derive(Clone)]
pub struct RootKey(PrivateKey);

impl RootKey {
    /// Wraps a private key as the fabric root key.
    pub fn new(key: PrivateKey) -> Self {
        RootKey(key)
    }

    /// The underlying private key, for vault storage.
    pub fn private_key(&self) -> &PrivateKey {
        &self.0
    }
}

impl Signer for RootKey {
    fn public_key(&self) -> P256PublicKey {
        self.0.public_key()
    }

    fn sign(&self, message: &[u8]) -> Result<EcdsaSignature, CryptoError> {
        self.0.sign(message)
    }
}

impl ZeroizeOnDrop for RootKey {}

impl fmt::Debug for RootKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RootKey(<redacted>)")
    }
}

/// The compressed fabric id (Core spec 4.3.2.2): `HKDF-SHA256(ikm = root public key without
/// its 0x04 prefix, salt = fabric id big-endian, info = "CompressedFabric", L = 8)`.
pub fn compressed_fabric_id(
    root_public_key: &P256PublicKey,
    fabric_id: FabricId,
) -> Option<CompressedFabricId> {
    let point = root_public_key.as_bytes();
    let xy = point.get(1..)?;
    let mut out = [0u8; 8];
    hkdf_sha256(
        &fabric_id.get().to_be_bytes(),
        xy,
        b"CompressedFabric",
        &mut out,
    )
    .then_some(CompressedFabricId::from_bytes(out))
}

impl Ipk {
    /// The operational group key for an epoch key (Core spec 4.17.2):
    /// `HKDF-SHA256(ikm = epoch key, salt = compressed fabric id, info = "GroupKey v1.0", 16)`.
    pub fn operational(&self, compressed_fabric_id: CompressedFabricId) -> Option<Ipk> {
        let mut out = [0u8; 16];
        let ok = hkdf_sha256(
            &compressed_fabric_id.to_bytes(),
            &self.0,
            b"GroupKey v1.0",
            &mut out,
        );
        let key = ok.then_some(Ipk(out));
        out.zeroize();
        key
    }
}
