use serde::{Deserialize, Serialize};

/// Encryption policy for the direct channel. Auto negotiates the TLS cipher
/// and uses ChaCha20-Poly1305 for direct UDP data.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum PeerCipher {
    #[default]
    Auto = 0,
    #[serde(rename = "aes_128_gcm")]
    Aes128Gcm = 1,
    #[serde(rename = "aes_256_gcm")]
    Aes256Gcm = 2,
    #[serde(rename = "chacha20_poly1305")]
    ChaCha20Poly1305 = 3,
}

impl PeerCipher {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Aes128Gcm => "aes_128_gcm",
            Self::Aes256Gcm => "aes_256_gcm",
            Self::ChaCha20Poly1305 => "chacha20_poly1305",
        }
    }

    pub(crate) fn from_wire(value: u8) -> Option<Self> {
        match value {
            1 => Some(Self::Aes128Gcm),
            2 => Some(Self::Aes256Gcm),
            3 => Some(Self::ChaCha20Poly1305),
            _ => None,
        }
    }
}

impl std::str::FromStr for PeerCipher {
    type Err = &'static str;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.trim() {
            "auto" => Ok(Self::Auto),
            "aes_128_gcm" => Ok(Self::Aes128Gcm),
            "aes_256_gcm" => Ok(Self::Aes256Gcm),
            "chacha20_poly1305" => Ok(Self::ChaCha20Poly1305),
            _ => Err("expected auto, aes_128_gcm, aes_256_gcm or chacha20_poly1305"),
        }
    }
}
