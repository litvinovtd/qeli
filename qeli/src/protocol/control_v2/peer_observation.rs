//! No IP address, port, session ID or grant ID is taken from an observation datagram.
//! The receiving server only uses the source tuple reported by its UDP socket.
pub(crate) const MAGIC: &[u8; 4] = b"QPO1";
pub(crate) const SIZE: usize = MAGIC.len() + 32;

#[cfg(any(
    test,
    all(
        feature = "experimental-peer-client",
        any(
            target_os = "linux",
            target_os = "android",
            target_os = "windows",
            target_os = "macos",
            target_os = "ios"
        )
    )
))]
pub(crate) fn encode(token: &[u8; 32]) -> [u8; SIZE] {
    let mut bytes = [0; SIZE];
    bytes[..4].copy_from_slice(MAGIC);
    bytes[4..].copy_from_slice(token);
    bytes
}

#[cfg(feature = "experimental-peer-control")]
pub(crate) fn decode(bytes: &[u8]) -> Option<&[u8; 32]> {
    bytes.strip_prefix(MAGIC.as_slice())?.try_into().ok()
}
