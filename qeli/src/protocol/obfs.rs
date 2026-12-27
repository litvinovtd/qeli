//! `obfs` wire mode — a polymorphic, structure-free transport obfuscation.
//!
//! Unlike `fake-tls` (which mimics a TLS 1.3 handshake), this mode XORs the
//! *entire* connection with a ChaCha20 keystream keyed by a pre-shared key. On
//! the wire there is no protocol structure at all — just a short random nonce
//! prelude followed by random-looking bytes. This is the right choice against
//! DPI that signatures *known* protocols (incl. fake-TLS / JA3); the trade-off
//! is that "looks like nothing" can itself be blocked by allow-list DPI.
//!
//! Keying: each side sends a random 12-byte nonce in the clear at connection
//! start, then derives its send keystream from `(psk, own_nonce)` and its
//! receive keystream from `(psk, peer_nonce)`. ChaCha20's seekable keystream
//! lets `poll_write` rewind on partial writes, so the transform is exact and
//! never desyncs.
//!
//! Integrity: this outer transform intentionally provides camouflage only. Tunnel
//! records inside it are always authenticated by the PacketCodec AEAD; an on-path bit
//! flip can corrupt or terminate a connection (as can a dropped TCP segment/datagram)
//! but cannot become accepted inner plaintext. Keep that invariant covered end-to-end.
//!//! Limit: the IETF ChaCha20 keystream is 256 GiB per direction. If a single
//! session transfers more than that one way, `poll_write` returns an error and
//! the connection reconnects with a fresh nonce — fail-safe, never reusing
//! keystream. Document for very-high-volume long-lived links.

use bytes::BytesMut;
use chacha20::cipher::{KeyIvInit, StreamCipher, StreamCipherSeek};
use chacha20::ChaCha20;
use rand::prelude::*;
use sha2::{Digest, Sha256};
use std::io;
use std::pin::Pin;
use std::task::{ready, Context, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::TcpStream;

const NONCE_LEN: usize = 12;

/// Bytes `obfs_datagram_seal` prepends to a datagram: a 1-byte tag + the nonce. Public
/// because the handshake fragmenter budgets for it (obfs seals the *outer* datagram,
/// on top of the QUIC mask) — see [`crate::protocol::udp_frag::MAX_CHUNK`].
pub const OBFS_SEAL_OVERHEAD: usize = 1 + NONCE_LEN;

/// Hard caps for the AmneziaWG-style junk feature (F2), to bound memory.
const AWG_JC_CAP: u32 = 128;
const AWG_LEN_CAP: u16 = 1400;

/// Maximum WebSocket payload we emit per binary frame (F3). Reads still accept
/// the 8-byte extended-length form, but we never produce frames larger than this.
const WS_FRAME_MAX: usize = 16384;

/// Hard cap on control frames owed to the peer (Pong per Ping, one Close echo).
///
/// The queue drains only on the WRITE path, and during the pre-auth nonce exchange the
/// write half does not exist yet — so without a cap an unauthenticated peer can grow it
/// without bound. Matches the cap the Kotlin/Swift/C# ports use. (Audit 2026-08-04, H-03.)
const MAX_CONTROL_OUT: usize = 8;

/// AmneziaWG-style pre-handshake junk parameters (F2). Config-gated, OFF by
/// default. Both ends MUST agree on `jc` (the count of junk records exchanged);
/// `jmin`/`jmax` bound each record's random length and are sender-only.
#[derive(Clone, Copy, Debug)]
pub struct AwgParams {
    pub enabled: bool,
    pub jc: u32,
    pub jmin: u16,
    pub jmax: u16,
}

impl Default for AwgParams {
    fn default() -> Self {
        Self {
            enabled: false,
            jc: 0,
            jmin: 40,
            jmax: 300,
        }
    }
}

impl AwgParams {
    /// Effective junk-record count after applying the config gate and cap.
    /// Zero when disabled or `jc == 0` (→ byte-identical to the pre-F2 wire).
    /// `pub` so the UDP junk path (client/mod.rs) applies the identical gate/cap.
    pub fn effective_jc(&self) -> u32 {
        if self.enabled {
            self.jc.min(AWG_JC_CAP)
        } else {
            0
        }
    }

    /// Clamp the per-record length window into `[jmin, min(jmax, CAP)]`.
    /// `pub` so the UDP junk path reuses the identical clamp as the TCP obfs path.
    pub fn clamp_window(&self) -> (u16, u16) {
        let jmax = self.jmax.min(AWG_LEN_CAP);
        let jmin = self.jmin.min(jmax);
        (jmin, jmax)
    }
}

/// Derive the 32-byte obfuscation key from the configured pre-shared key.
pub fn derive_obfs_key(psk: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"qeli-obfs-key-v1");
    h.update(psk.as_bytes());
    h.finalize().into()
}

fn cipher_from(key: &[u8; 32], nonce: &[u8; NONCE_LEN]) -> ChaCha20 {
    ChaCha20::new_from_slices(key, nonce).expect("valid chacha20 key/nonce length")
}

/// WebSocket-Upgrade fronting for the `obfs` wire mode.
///
/// Plain `obfs` puts a high-entropy random nonce on the wire from byte 1 — exactly
/// the "fully encrypted traffic" shape that the GFW (Wu et al., USENIX'23) and the
/// Russian TSPU block via byte-distribution heuristics: a connection whose first
/// packet matches none of the exemptions (first 6 bytes printable / >50% printable
/// / >20-byte printable run) is classified as encrypted and dropped.
///
/// We prepend a real-looking WebSocket Upgrade handshake (printable HTTP text
/// terminated by `\r\n\r\n`) before the nonce exchange. The first packet is now
/// dominated by ASCII text → all three exemptions fire → it is let through. After
/// the `101 Switching Protocols` a binary stream is exactly what a real WebSocket
/// carries, so the remaining (random) bytes are unremarkable. The request is
/// randomised per connection (path / Host / key) so there is no static signature,
/// and the server computes a spec-correct `Sec-WebSocket-Accept` so the exchange
/// also survives a WebSocket-aware parser.
// Public for the standalone fuzz crate: this HTTP head is received before
// authentication and therefore has to be exercised directly with arbitrary bytes.
pub mod ws {
    use base64::Engine;
    use hkdf::Hkdf;
    use rand::prelude::*;
    use sha2::Sha256;
    use std::io;
    use subtle::ConstantTimeEq;
    use tokio::io::{AsyncRead, AsyncReadExt};

    const GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    const MAX_HEAD: usize = 4096;

    /// A few realistic desktop browser User-Agents; one is picked per connection.
    const USER_AGENTS: &[&str] = &[
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15",
        "Mozilla/5.0 (X11; Linux x86_64; rv:125.0) Gecko/20100101 Firefox/125.0",
    ];

    /// Minimal inline SHA-1 (RFC 3174). Used only to compute the
    /// `Sec-WebSocket-Accept` token — avoids pulling in a `sha1` crate dependency.
    fn sha1(data: &[u8]) -> [u8; 20] {
        let mut h: [u32; 5] = [
            0x6745_2301,
            0xEFCD_AB89,
            0x98BA_DCFE,
            0x1032_5476,
            0xC3D2_E1F0,
        ];
        let bit_len = (data.len() as u64).wrapping_mul(8);
        let mut msg = data.to_vec();
        msg.push(0x80);
        while msg.len() % 64 != 56 {
            msg.push(0);
        }
        msg.extend_from_slice(&bit_len.to_be_bytes());

        for chunk in msg.as_chunks::<64>().0 {
            let mut w = [0u32; 80];
            for (i, word) in w.iter_mut().take(16).enumerate() {
                *word = u32::from_be_bytes([
                    chunk[i * 4],
                    chunk[i * 4 + 1],
                    chunk[i * 4 + 2],
                    chunk[i * 4 + 3],
                ]);
            }
            for i in 16..80 {
                w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
            }
            let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
            for (i, &wi) in w.iter().enumerate() {
                let (f, k) = match i {
                    0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                    20..=39 => (b ^ c ^ d, 0x6ED9_EBA1),
                    40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                    _ => (b ^ c ^ d, 0xCA62_C1D6),
                };
                let tmp = a
                    .rotate_left(5)
                    .wrapping_add(f)
                    .wrapping_add(e)
                    .wrapping_add(k)
                    .wrapping_add(wi);
                e = d;
                d = c;
                c = b.rotate_left(30);
                b = a;
                a = tmp;
            }
            h[0] = h[0].wrapping_add(a);
            h[1] = h[1].wrapping_add(b);
            h[2] = h[2].wrapping_add(c);
            h[3] = h[3].wrapping_add(d);
            h[4] = h[4].wrapping_add(e);
        }
        let mut out = [0u8; 20];
        for (i, word) in h.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    fn b64(data: &[u8]) -> String {
        base64::engine::general_purpose::STANDARD.encode(data)
    }

    /// The WebSocket endpoint path, derived from the obfs PSK.
    ///
    /// Replaces the per-connection RANDOM path. Two things were wrong with random:
    ///
    /// 1. The server upgraded on ANY request-target, because `build_response` only ever
    ///    checked the `GET ` prefix. A server presenting itself as nginx upgrades only on
    ///    the locations its operator configured, so a correct Upgrade to `/aZ8k2Qx` coming
    ///    back `101` was a single-request, zero-ambiguity signature.
    /// 2. A real WebSocket service has ONE stable endpoint (`/ws`, `/socket.io/`). Every
    ///    client picking a fresh 12..28-char path meant an observer watching one address
    ///    saw a stream of never-repeating targets — closer to a scanner than to a site.
    ///
    /// Deriving from the PSK fixes both: the path is stable per deployment (so it reads
    /// like a real endpoint) and unguessable without the PSK (so a prober cannot elicit a
    /// `101` at all — it gets the same `404` as any other wrong path).
    ///
    /// 24 url-safe base64 chars keep the request-line's printable run far above the
    /// 20-byte FET exemption threshold, which is what the random path was also buying.
    pub fn derive_path(key: &[u8; 32]) -> String {
        let hk = Hkdf::<Sha256>::new(None, key);
        let mut out = [0u8; 18];
        hk.expand(b"qeli-ws-path-v1", &mut out)
            .expect("hkdf expand ws path");
        format!(
            "/{}",
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(out)
        )
    }

    /// `Sec-WebSocket-Accept` for a client-supplied `Sec-WebSocket-Key` (RFC 6455).
    pub fn accept_token(ws_key: &str) -> String {
        let mut buf = ws_key.as_bytes().to_vec();
        buf.extend_from_slice(GUID.as_bytes());
        b64(&sha1(&buf))
    }

    /// Build a randomised WebSocket Upgrade request (the client's first bytes).
    ///
    /// `host` is the value for the `Host:` header. Production callers always pass
    /// the actual connect host or an operator-configured front. `None` is retained only
    /// for defensive API compatibility and uses `localhost`, never an unrelated CDN.
    ///
    /// The header used to ALWAYS be a random pick from a five-entry pool of big-name
    /// domains, sent in the clear to whatever VPS the client dialled. A passive observer
    /// only has to compare `Host: www.cloudflare.com` against a destination address that
    /// demonstrably does not belong to Cloudflare — one packet, no statistics. Using the
    /// real connect hostname makes the header consistent with the destination, and the
    /// existing `obfuscation.sni` override lets an operator pin a genuine front domain
    /// when one is actually in front. (Audit 2026-07-27, E2.)
    pub fn build_request(host: Option<&str>, key: &[u8; 32]) -> Vec<u8> {
        build_request_with_accept(host, key).0
    }

    /// Build the request and retain the exact RFC 6455 accept value the response must carry.
    /// The public wrapper above stays convenient for tests and callers that only need bytes.
    pub(super) fn build_request_with_accept(
        host: Option<&str>,
        key: &[u8; 32],
    ) -> (Vec<u8>, String) {
        let mut rng = rand::rng();
        let host = match host {
            Some(h) if !h.is_empty() => h,
            _ => "localhost",
        };
        let ua = USER_AGENTS[rng.random_range(0..USER_AGENTS.len())];

        // The endpoint path is derived from the PSK, not random — see `derive_path`.
        let path = derive_path(key);

        let mut nonce = [0u8; 16];
        rng.fill_bytes(&mut nonce);
        let ws_key = b64(&nonce);

        let expected_accept = accept_token(&ws_key);
        let request = format!(
            "GET {path} HTTP/1.1\r\n\
             Host: {host}\r\n\
             User-Agent: {ua}\r\n\
             Accept: */*\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: {ws_key}\r\n\
             Sec-WebSocket-Version: 13\r\n\
             \r\n"
        )
        .into_bytes();
        (request, expected_accept)
    }

    /// Validate the complete server upgrade response, including the challenge binding.
    /// Accepting only the status line allowed an HTTP endpoint (or active interceptor) to
    /// return an arbitrary 101 and move the client into the binary tunnel handshake.
    pub(super) fn validate_response(head: &[u8], expected_accept: &str) -> bool {
        let Some(head) = HttpHead::parse(head) else {
            return false;
        };
        let Ok(status) = std::str::from_utf8(head.start) else {
            return false;
        };
        if !status.starts_with("HTTP/1.1 101 ")
            || !head.bodyless()
            || head.has("sec-websocket-extensions")
            || head.has("sec-websocket-protocol")
        {
            return false;
        }
        head.upgrade()
            && head
                .single("sec-websocket-accept")
                .is_some_and(|v| v.as_bytes().ct_eq(expected_accept.as_bytes()).unwrap_u8() == 1)
    }

    /// Build the `101 Switching Protocols` response for a received request head, or
    /// `None` when the head is not a well-formed WebSocket upgrade.
    ///
    /// THIS GATE IS THE POINT. The previous version answered `101` to ANYTHING that ended
    /// in a blank line, and when `Sec-WebSocket-Key` was absent it invented a RANDOM
    /// `Sec-WebSocket-Accept`. So `curl -i http://server:port/` — a plain GET with no
    /// `Upgrade` header — came back as `101 Switching Protocols`, which no real HTTP or
    /// WebSocket server on earth does. That is a single-request, zero-ambiguity signature
    /// for an active prober, in the one mode whose entire job is to look like ordinary
    /// web traffic; the module doc even claimed the exchange "survives a WebSocket-aware
    /// parser". RFC 6455 §4.2.1 requires all of: a GET, `Upgrade: websocket`,
    /// `Connection` containing `upgrade`, and a `Sec-WebSocket-Key` that is 16 bytes of
    /// base64. Anything else must get an ordinary error, not an upgrade.
    /// (Audit 2026-07-27, E1.)
    pub fn build_response(req_head: &[u8], key: &[u8; 32]) -> Option<Vec<u8>> {
        let head = HttpHead::parse(req_head)?;
        let request_line = std::str::from_utf8(head.start).ok()?;
        let mut parts = request_line.split(' ');
        if parts.next()? != "GET" {
            return None;
        }
        let target = parts.next()?;
        if parts.next()? != "HTTP/1.1" || parts.next().is_some() {
            return None;
        }
        let expected = derive_path(key);
        if target.as_bytes().ct_eq(expected.as_bytes()).unwrap_u8() != 1
            || !head.upgrade()
            || !head.bodyless()
            || head.single("host").is_none_or(str::is_empty)
            || head.single("sec-websocket-version") != Some("13")
        {
            return None;
        }
        let ws_key = head.single("sec-websocket-key")?;
        // RFC 6455: the key is exactly 16 random bytes, base64-encoded.
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(ws_key.trim())
            .ok()?;
        if decoded.len() != 16 {
            return None;
        }
        Some(
            format!(
                "HTTP/1.1 101 Switching Protocols\r\n\
                 Upgrade: websocket\r\n\
                 Connection: Upgrade\r\n\
                 Sec-WebSocket-Accept: {}\r\n\
                 \r\n",
                accept_token(ws_key.trim())
            )
            .into_bytes(),
        )
    }

    /// `Date:` in RFC 7231 IMF-fixdate, e.g. `Tue, 04 Aug 2026 09:12:33 GMT`.
    ///
    /// nginx emits `Date` on every single response. A reply carrying `Server: nginx` and
    /// no `Date` is distinguishable on its own, so the cover page has to have a real one.
    pub fn http_date(now: std::time::SystemTime) -> String {
        let secs = now
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let days = secs.div_euclid(86_400);
        let tod = secs.rem_euclid(86_400);
        let (hh, mm, ss) = (tod / 3600, (tod % 3600) / 60, tod % 60);

        // 1970-01-01 was a Thursday (index 4 with Sunday = 0).
        const WD: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
        let wd = WD[(days + 4).rem_euclid(7) as usize];

        // civil_from_days (Howard Hinnant): shift the era so that March is month 1, which
        // puts the leap day at the end of the year and removes the special-casing.
        let z = days + 719_468;
        let era = z.div_euclid(146_097);
        let doe = z.rem_euclid(146_097);
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let d = doy - (153 * mp + 2) / 5 + 1;
        let m = if mp < 10 { mp + 3 } else { mp - 9 };
        let y = yoe + era * 400 + i64::from(m <= 2);

        const MON: [&str; 12] = [
            "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
        ];
        format!(
            "{wd}, {d:02} {} {y} {hh:02}:{mm:02}:{ss:02} GMT",
            MON[(m - 1) as usize]
        )
    }

    /// nginx's own `404 Not Found` page, byte for byte, for any request that is not an
    /// Upgrade to our endpoint.
    ///
    /// This used to be a `400 Bad Request`. That was the tell: nginx reserves 400 for a
    /// request it could not PARSE (a bad request-line, a malformed header, a missing
    /// `Host` on HTTP/1.1). A syntactically perfect `GET / HTTP/1.1` answered with
    /// `400 Bad Request` + `Server: nginx` is a combination real nginx cannot produce, so
    /// `curl -i http://server:443/` identified the server in ONE request. 404 is what an
    /// ordinary web server actually says about a location that does not exist, and it is
    /// the same answer a wrong-path Upgrade now gets — the two cases are indistinguishable
    /// from outside, which is the point. (Audit 2026-08-04, M-06.)
    pub fn build_reject() -> Vec<u8> {
        const BODY: &str = "<html>\r\n<head><title>404 Not Found</title></head>\r\n\
                            <body>\r\n<center><h1>404 Not Found</h1></center>\r\n\
                            <hr><center>nginx</center>\r\n</body>\r\n</html>\r\n";
        format!(
            "HTTP/1.1 404 Not Found\r\n\
             Server: nginx\r\n\
             Date: {}\r\n\
             Content-Type: text/html\r\n\
             Content-Length: {}\r\n\
             Connection: close\r\n\
             \r\n{BODY}",
            http_date(std::time::SystemTime::now()),
            BODY.len()
        )
        .into_bytes()
    }

    /// One bounded HTTP/1.1 head, parsed as bytes so opaque unused field values
    /// may contain obs-text. Critical fields must be ASCII and unambiguous.
    struct HttpHead<'a> {
        start: &'a [u8],
        fields: Vec<(&'a [u8], &'a [u8])>,
    }
    impl<'a> HttpHead<'a> {
        fn parse(bytes: &'a [u8]) -> Option<Self> {
            if bytes.len() > MAX_HEAD || !bytes.ends_with(b"\r\n\r\n") {
                return None;
            }
            let mut lines = bytes[..bytes.len() - 2].split_inclusive(|&b| b == b'\n');
            let start = lines.next()?.strip_suffix(b"\r\n")?;
            if start.is_empty() || start.iter().any(|&b| !(b' '..=b'~').contains(&b)) {
                return None;
            }
            let mut fields = Vec::new();
            for line in lines {
                let line = line.strip_suffix(b"\r\n")?;
                let colon = line.iter().position(|&b| b == b':')?;
                let name = &line[..colon];
                if name.is_empty()
                    || !name
                        .iter()
                        .all(|&b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
                {
                    return None;
                }
                let value = &line[colon + 1..];
                if value.iter().any(|&b| (b < b' ' && b != b'\t') || b == 0x7f) {
                    return None;
                }
                let value = value.trim_ascii();
                fields.push((name, value));
            }
            Some(Self { start, fields })
        }
        fn has(&self, name: &str) -> bool {
            self.fields
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case(name.as_bytes()))
        }
        fn single(&self, name: &str) -> Option<&'a str> {
            let mut matches = self
                .fields
                .iter()
                .filter(|(k, _)| k.eq_ignore_ascii_case(name.as_bytes()));
            let (_, value) = matches.next()?;
            if matches.next().is_some() || !value.is_ascii() {
                return None;
            }
            std::str::from_utf8(value).ok()
        }
        fn upgrade(&self) -> bool {
            self.single("upgrade")
                .is_some_and(|v| v.eq_ignore_ascii_case("websocket"))
                && self
                    .fields
                    .iter()
                    .filter(|(k, _)| k.eq_ignore_ascii_case(b"connection"))
                    .any(|(_, v)| {
                        v.is_ascii()
                            && v.split(|&b| b == b',')
                                .any(|token| token.trim_ascii().eq_ignore_ascii_case(b"upgrade"))
                    })
        }
        fn bodyless(&self) -> bool {
            !self.has("transfer-encoding")
                && (!self.has("content-length")
                    || self
                        .single("content-length")
                        .is_some_and(|v| !v.is_empty() && v.bytes().all(|b| b == b'0')))
        }
    }

    /// Read an HTTP head (up to and including `\r\n\r\n`) from `inner`, bounded to
    /// [`MAX_HEAD`] bytes (anti-OOM). Reads one byte at a time — the head is a few
    /// hundred bytes and happens exactly once per connection.
    pub async fn read_head<S: AsyncRead + Unpin>(inner: &mut S) -> io::Result<Vec<u8>> {
        let mut buf = Vec::with_capacity(256);
        let mut byte = [0u8; 1];
        loop {
            inner.read_exact(&mut byte).await?;
            buf.push(byte[0]);
            if buf.len() > MAX_HEAD {
                return Err(io::Error::other("obfs ws: handshake head too large"));
            }
            if buf.len() >= 4 && &buf[buf.len() - 4..] == b"\r\n\r\n" {
                return Ok(buf);
            }
        }
    }
}

// ── WebSocket binary framing (F3) ───────────────────────────────────────────
//
// After the `101 Switching Protocols` handshake, the ENTIRE post-101 stream
// (junk, the nonce exchange, and all data) is carried as RFC-6455 binary frames
// (opcode 0x2, FIN=1). This is applied ONLY on the `fronting=websocket` path;
// when fronting is off the post-nonce stream stays a raw continuous ChaCha20-XOR
// exactly as before (regression-critical).
//
// Transform order (client→server): ChaCha20-XOR the plaintext FIRST, then apply
// the WS mask XOR on top of the ciphertext. server→client frames are unmasked
// (per RFC 6455). The ChaCha20 keystream is continuous over PAYLOAD bytes only.

/// Encode one RFC-6455 binary frame header for a payload of length `len`.
/// `mask`: `Some(4-byte key)` for client→server (MASK=1), `None` for server→client.
fn ws_append_header(out: &mut Vec<u8>, len: usize, mask: Option<[u8; 4]>) {
    out.push(0x82); // FIN=1, opcode=0x2 (binary)
    let mask_bit: u8 = if mask.is_some() { 0x80 } else { 0x00 };
    if len <= 125 {
        out.push(mask_bit | (len as u8));
    } else if len <= 65535 {
        out.push(mask_bit | 126);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(mask_bit | 127);
        out.extend_from_slice(&(len as u64).to_be_bytes());
    }
    if let Some(m) = mask {
        out.extend_from_slice(&m);
    }
}

#[cfg(test)]
fn ws_frame_header(len: usize, mask: Option<[u8; 4]>) -> Vec<u8> {
    let mut out = Vec::with_capacity(14);
    ws_append_header(&mut out, len, mask);
    out
}

/// The mask starts at byte zero of each frame, independent of the frame's
/// offset in the I/O buffer. Native-endian words work on unaligned slices.
fn ws_apply_mask(payload: &mut [u8], mask: [u8; 4]) {
    let key = u32::from_ne_bytes(mask);
    let (words, tail) = payload.as_chunks_mut::<4>();
    for word in words {
        *word = (u32::from_ne_bytes(*word) ^ key).to_ne_bytes();
    }
    for (byte, key) in tail.iter_mut().zip(mask) {
        *byte ^= key;
    }
}

/// Append one complete binary frame, leaving the payload ready for the
/// caller to transform in place. Previously queued controls stay untouched.
fn ws_append_frame<'a>(out: &'a mut Vec<u8>, data: &[u8], mask: Option<[u8; 4]>) -> &'a mut [u8] {
    debug_assert!(data.len() <= WS_FRAME_MAX);
    out.reserve(14 + data.len());
    ws_append_header(out, data.len(), mask);
    let start = out.len();
    out.extend_from_slice(data);
    &mut out[start..]
}

/// Control frames owed to the peer, shared between the read half (which detects the
/// Ping/Close) and the write half (which is the only side able to send). See
/// `WsReframer::control_out`. (Audit 2026-07-27, E3.)
#[derive(Default)]
struct WsControls {
    replies: Vec<(u8, Vec<u8>)>,
    closing: bool,
    sent: bool,
    failed: bool,
    reader: Option<std::task::Waker>,
    writer: Option<std::task::Waker>,
}
type ControlQueue = std::sync::Arc<std::sync::Mutex<WsControls>>;

fn valid_ws_close(payload: &[u8]) -> bool {
    if payload.is_empty() {
        return true;
    }
    if payload.len() < 2 {
        return false;
    }
    let code = u16::from_be_bytes([payload[0], payload[1]]);
    // RFC6455 + IANA registered protocol codes; application/private ranges.
    matches!(code, 1000..=1003 | 1007..=1014 | 3000..=4999)
        && std::str::from_utf8(&payload[2..]).is_ok()
}

/// Encode ONE control frame (FIN set, opcode `op`, payload verbatim). Control frames
/// are never fragmented and carry at most 125 bytes (RFC 6455 §5.5), so the extended
/// length forms `ws_frame_header` handles are never needed here.
fn ws_encode_control(op: u8, payload: &[u8], masked: bool) -> Vec<u8> {
    let payload = &payload[..payload.len().min(125)];
    let mut out = Vec::with_capacity(payload.len() + 6);
    out.push(0x80 | (op & 0x0f));
    if masked {
        let mut mask = [0u8; 4];
        rand::rng().fill_bytes(&mut mask);
        out.push(0x80 | payload.len() as u8);
        out.extend_from_slice(&mask);
        for (i, &b) in payload.iter().enumerate() {
            out.push(b ^ mask[i % 4]);
        }
    } else {
        out.push(payload.len() as u8);
        out.extend_from_slice(payload);
    }
    out
}

/// Wrap already-ciphered bytes, choosing a fresh mask per client frame.
fn ws_encode_frames(cipher_bytes: &[u8], masked: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(cipher_bytes.len() + 14);
    for chunk in cipher_bytes.chunks(WS_FRAME_MAX) {
        let mask = masked.then(|| rand::random::<u32>().to_ne_bytes());
        let payload = ws_append_frame(&mut out, chunk, mask);
        if let Some(key) = mask {
            ws_apply_mask(payload, key);
        }
    }
    out
}

/// Stateful reader-side reframer for the WS binary stream (F3). TCP can split a
/// frame header across reads or coalesce a frame tail with the next header, so
/// this buffers all unconsumed raw wire bytes and extracts whole frames on
/// demand. It keeps NO ChaCha20 state — the returned bytes are the UNMASKED
/// ciphertext, which the caller's read cipher decrypts (keystream continuous over
/// payload bytes only).
#[derive(Default)]
struct WsReframer {
    /// RFC 6455 direction contract: client frames are masked and server frames are not.
    /// `None` is retained only for direction-agnostic parser unit tests.
    expected_masked: Option<bool>,
    /// Whether a fragmented binary message is awaiting continuation frames.
    fragment_open: bool,
    /// Terminal parser/transport failure, reported after earlier payload drains.
    error: Option<(io::ErrorKind, String)>,
    /// Raw wire bytes read but not yet parsed into completed frames.
    buf: Vec<u8>,
    /// Delivered (binary) payload bytes ready to hand to the caller.
    pending: Vec<u8>,
    /// Read cursor into `pending` (bytes before it were already returned).
    pending_off: usize,
    /// Bounded replies shared with the writer. A control event wakes the existing
    /// writer; unsplit and pre-auth readers drive replies themselves. Close is
    /// prioritized, and readers wait for its flush before reporting EOF.
    control_out: ControlQueue,
    /// Terminal peer Close; frames after it are never parsed or delivered.
    close_received: bool,
}

impl WsReframer {
    fn with_expected_mask(expected_masked: bool) -> Self {
        Self {
            expected_masked: Some(expected_masked),
            ..Self::default()
        }
    }

    /// Append newly-read raw wire bytes.
    fn feed(&mut self, data: &[u8]) {
        self.buf.extend_from_slice(data);
    }

    /// Try to parse and consume ONE complete frame from `self.buf`. On success,
    /// binary-frame payloads are appended (unmasked) to `self.pending`; control /
    /// non-binary frames are consumed and discarded. Returns the outcome so callers
    /// can distinguish "consumed a binary frame" (even a zero-length one) from
    /// "consumed a control frame" and from "need more bytes".
    fn parse_one_frame(&mut self) -> io::Result<FrameParse> {
        if self.close_received || self.buf.len() < 2 {
            return Ok(FrameParse::NeedMore);
        }
        let b0 = self.buf[0];
        let b1 = self.buf[1];
        let fin = (b0 & 0x80) != 0;
        if b0 & 0x70 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "obfs ws: RSV bits set without a negotiated extension",
            ));
        }
        let opcode = b0 & 0x0f;
        if !matches!(opcode, 0x0 | 0x2 | 0x8 | 0x9 | 0xA) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "obfs ws: unsupported opcode",
            ));
        }
        let masked = (b1 & 0x80) != 0;
        if self
            .expected_masked
            .is_some_and(|expected| expected != masked)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "obfs ws: invalid MASK bit for peer direction",
            ));
        }
        let len7 = (b1 & 0x7f) as usize;
        if opcode & 0x08 != 0 && (!fin || len7 > 125) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "obfs ws: fragmented or oversized control frame",
            ));
        }
        let mut off = 2usize;
        let payload_len: usize = if len7 == 126 {
            if self.buf.len() < off + 2 {
                return Ok(FrameParse::NeedMore);
            }
            let l = u16::from_be_bytes([self.buf[off], self.buf[off + 1]]) as usize;
            off += 2;
            if l < 126 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "obfs ws: nonminimal payload length",
                ));
            }
            l
        } else if len7 == 127 {
            if self.buf.len() < off + 8 {
                return Ok(FrameParse::NeedMore);
            }
            let mut a = [0u8; 8];
            a.copy_from_slice(&self.buf[off..off + 8]);
            off += 8;
            // Compare in u64 BEFORE narrowing. `as usize` truncates on the 32-bit targets
            // this project ships (mipsel / armv7 routers), so a declared length of
            // 0x0000_0001_0000_0400 became 0x400 there: the cap check below passed, the
            // parser consumed 1024 bytes as payload and desynchronised the stream instead
            // of erroring — while the same frame was correctly rejected on 64-bit. The WS
            // header travels in the clear over ChaCha20, so an on-path party can craft it.
            // (Audit 2026-07-27, F4.)
            let declared = u64::from_be_bytes(a);
            if declared < 65536 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "obfs ws: nonminimal payload length",
                ));
            }
            if declared > WS_FRAME_MAX as u64 {
                return Err(io::Error::other("obfs ws: frame payload exceeds cap"));
            }
            declared as usize
        } else {
            len7
        };
        if payload_len > WS_FRAME_MAX {
            return Err(io::Error::other("obfs ws: frame payload exceeds cap"));
        }
        let mut mask = [0u8; 4];
        if masked {
            if self.buf.len() < off + 4 {
                return Ok(FrameParse::NeedMore);
            }
            mask.copy_from_slice(&self.buf[off..off + 4]);
            off += 4;
        }
        if self.buf.len() < off + payload_len {
            return Ok(FrameParse::NeedMore); // full payload not yet buffered
        }
        // Update fragmentation state only once the whole frame is present; doing it while a
        // partial frame is buffered would make the next poll see a false duplicate/open.
        let deliver = match opcode {
            0x0 => {
                if !self.fragment_open {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "obfs ws: continuation without an open message",
                    ));
                }
                if fin {
                    self.fragment_open = false;
                }
                true
            }
            0x2 => {
                if self.fragment_open {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "obfs ws: new data frame before final continuation",
                    ));
                }
                self.fragment_open = !fin;
                true
            }
            _ => false,
        };
        if deliver {
            let start = self.pending.len();
            self.pending
                .extend_from_slice(&self.buf[off..off + payload_len]);
            if masked {
                ws_apply_mask(&mut self.pending[start..], mask);
            }
        } else if opcode == 0x9 || opcode == 0x8 {
            // Ping -> Pong (echo the payload), Close -> Close (echo the status code).
            // The shared writer/handshake path emits these bounded responses.
            let payload: Vec<u8> = self.buf[off..off + payload_len]
                .iter()
                .enumerate()
                .map(|(i, &b)| if masked { b ^ mask[i % 4] } else { b })
                .collect();
            if opcode == 0x8 && !valid_ws_close(&payload) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "obfs ws: invalid Close payload",
                ));
            }
            let wake = {
                let mut q = self.control_out.lock().unwrap_or_else(|e| e.into_inner());
                if opcode == 0x8 {
                    self.close_received = true;
                    self.fragment_open = false;
                    q.closing = true;
                    // Close cannot be dropped behind outstanding Pongs.
                    q.replies.clear();
                    q.replies.push((0x8, payload));
                } else if !q.closing {
                    if q.replies.len() < MAX_CONTROL_OUT {
                        q.replies.push((0xA, payload));
                    } else {
                        *q.replies.last_mut().expect("nonempty capped queue") = (0xA, payload);
                    }
                }
                q.writer.take()
            };
            if let Some(waker) = wake {
                waker.wake();
            }
        }
        if self.close_received {
            self.buf.clear(); // Bytes after Close never become application data.
            return Ok(FrameParse::Control);
        }
        self.buf.drain(..off + payload_len);
        Ok(if deliver {
            FrameParse::Binary
        } else {
            FrameParse::Control
        })
    }

    /// Parse as many complete frames as are fully buffered.
    fn drain_frames(&mut self) -> io::Result<()> {
        if self.error.is_none() {
            loop {
                match self.parse_one_frame() {
                    Ok(FrameParse::NeedMore) => break,
                    Ok(_) => {}
                    Err(e) => {
                        self.error = Some((e.kind(), e.to_string()));
                        break;
                    }
                }
            }
        }
        // A malformed later frame cannot erase earlier complete payloads. The
        // inner PacketCodec still authenticates each delivered tunnel packet.
        if self.available() == 0 {
            if let Some((kind, message)) = &self.error {
                return Err(io::Error::new(*kind, message.clone()));
            }
        }
        Ok(())
    }

    /// True when EOF would truncate a header, mask key or payload already started on wire.
    fn has_incomplete_frame(&self) -> bool {
        !self.buf.is_empty() || self.fragment_open
    }

    /// Number of delivered payload bytes available to read.
    fn available(&self) -> usize {
        self.pending.len() - self.pending_off
    }

    /// Move up to `dst.len()` delivered payload bytes into `dst`; returns count.
    fn read_pending(&mut self, dst: &mut [u8]) -> usize {
        let n = self.available().min(dst.len());
        dst[..n].copy_from_slice(&self.pending[self.pending_off..self.pending_off + n]);
        self.pending_off += n;
        // Compact once fully drained to keep the buffer bounded.
        if self.pending_off == self.pending.len() {
            self.pending.clear();
            self.pending_off = 0;
        }
        n
    }

    /// Junk-phase helper: try to consume exactly ONE complete binary (delivered)
    /// frame from `self.buf`, discarding its payload. Returns `Ok(true)` if a
    /// binary frame was consumed (including a zero-length one). Non-binary/control
    /// frames are skipped without counting. `Ok(false)` means more bytes needed.
    fn try_discard_one_binary_frame(&mut self) -> io::Result<bool> {
        loop {
            match self.parse_one_frame()? {
                FrameParse::Binary => {
                    // Discard the delivered junk payload.
                    self.pending.clear();
                    self.pending_off = 0;
                    return Ok(true);
                }
                FrameParse::Control => continue, // skip, keep looking
                FrameParse::NeedMore => return Ok(false),
            }
        }
    }
}

/// Dedicated parser harness; absent from shipping builds and ABI.
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub fn fuzz_websocket_frames(data: &[u8]) {
    let Some((&flags, wire)) = data.split_first() else {
        return;
    };
    let mut r = WsReframer::with_expected_mask(flags & 1 != 0);
    let chunk = 1 + usize::from(flags >> 1);
    for bytes in wire.chunks(chunk) {
        r.feed(bytes);
        if r.drain_frames().is_err() {
            break;
        }
        let mut sink = [0; 512];
        while r.available() > 0 {
            r.read_pending(&mut sink);
        }
        assert!(
            r.control_out
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .replies
                .len()
                <= MAX_CONTROL_OUT
        );
        if r.close_received {
            break;
        }
    }
}

/// Outcome of parsing one WS frame from the reframer buffer.
enum FrameParse {
    /// A binary (delivered) frame was consumed; its payload is in `pending`.
    Binary,
    /// A control / non-binary frame was consumed and discarded.
    Control,
    /// Not enough bytes buffered yet.
    NeedMore,
}

// ── AmneziaWG junk records (F2) ─────────────────────────────────────────────

/// Emit `jc` junk records on `inner` in the non-websocket wire form:
/// `[u16 BE len][len random bytes]`, `len` uniform in `[jmin, jmax]`.
async fn send_junk_raw<S: AsyncWrite + Unpin>(
    inner: &mut S,
    jc: u32,
    jmin: u16,
    jmax: u16,
) -> io::Result<()> {
    for _ in 0..jc {
        let len = {
            let mut rng = rand::rng();
            if jmin >= jmax {
                jmin
            } else {
                rng.random_range(jmin..=jmax)
            }
        } as usize;
        let mut rec = Vec::with_capacity(2 + len);
        rec.extend_from_slice(&(len as u16).to_be_bytes());
        let body_start = rec.len();
        rec.resize(body_start + len, 0);
        rand::rng().fill_bytes(&mut rec[body_start..]);
        inner.write_all(&rec).await?;
    }
    if jc > 0 {
        inner.flush().await?;
    }
    Ok(())
}

/// Read and DISCARD exactly `jc` junk records in the non-websocket wire form.
async fn recv_junk_raw<S: AsyncRead + Unpin>(inner: &mut S, jc: u32) -> io::Result<()> {
    for _ in 0..jc {
        let mut lb = [0u8; 2];
        inner.read_exact(&mut lb).await?;
        let len = u16::from_be_bytes(lb);
        if len > AWG_LEN_CAP {
            return Err(io::Error::other("obfs awg: junk record exceeds cap"));
        }
        let mut sink = vec![0u8; len as usize];
        inner.read_exact(&mut sink).await?;
    }
    Ok(())
}

/// Emit `jc` junk records as WS binary frames (F3 form): each record is one WS
/// binary frame whose payload is `len` random bytes, `len` uniform in
/// `[jmin, jmax]`. `masked` selects client→server (true) vs server→client.
async fn send_junk_ws<S: AsyncWrite + Unpin>(
    inner: &mut S,
    jc: u32,
    jmin: u16,
    jmax: u16,
    masked: bool,
) -> io::Result<()> {
    for _ in 0..jc {
        let len = {
            let mut rng = rand::rng();
            if jmin >= jmax {
                jmin
            } else {
                rng.random_range(jmin..=jmax)
            }
        } as usize;
        let mut body = vec![0u8; len];
        rand::rng().fill_bytes(&mut body[..]);
        // Junk is raw random bytes (no ChaCha20); it is framed like any WS binary
        // frame. The `cipherbyte` here is simply the random junk payload.
        let frame = ws_encode_frames(&body, masked);
        inner.write_all(&frame).await?;
    }
    if jc > 0 {
        inner.flush().await?;
    }
    Ok(())
}

/// Read and DISCARD exactly `jc` junk records carried as WS binary frames. Feeds
/// the shared [`WsReframer`] so a partial frame is buffered correctly; any wire
/// bytes read past the `jc`-th junk frame stay inside `reframer.buf` for the
/// caller's subsequent nonce / data reads (TCP may coalesce the last junk frame
/// with the following nonce/data frames — nothing is over-consumed).
/// Handshake reads have no independent writer yet. Bound and flush the same
/// control queue while waiting for junk/nonce bytes, including a Close reply.
async fn ws_handshake_controls<S: AsyncWrite + Unpin>(
    inner: &mut S,
    rf: &mut WsReframer,
    masked: bool,
) -> io::Result<()> {
    let owed = {
        let mut q = rf.control_out.lock().unwrap_or_else(|e| e.into_inner());
        std::mem::take(&mut q.replies)
    };
    if owed.is_empty() {
        return Ok(());
    }
    let close = owed.iter().any(|(op, _)| *op == 8);
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        for (op, payload) in owed {
            inner
                .write_all(&ws_encode_control(op, &payload, masked))
                .await?;
        }
        inner.flush().await?;
        if close {
            inner.shutdown().await?;
        }
        Ok::<(), io::Error>(())
    })
    .await
    .map_err(|_| {
        io::Error::new(
            io::ErrorKind::TimedOut,
            "obfs ws: handshake control timeout",
        )
    })??;
    if close {
        rf.control_out
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .sent = true;
    }
    Ok(())
}

async fn recv_junk_ws<S: AsyncRead + AsyncWrite + Unpin>(
    inner: &mut S,
    jc: u32,
    reframer: &mut WsReframer,
    masked: bool,
) -> io::Result<()> {
    // This runs BEFORE the nonce exchange / auth, and the server's accept path has no
    // outer timeout around the handshake — so bound what an unauthenticated peer can
    // impose here:
    //  * a wall-clock deadline, so a slowloris dribbling bytes can't pin the accept
    //    task open forever; and
    //  * a total-bytes budget, because control frames are skipped WITHOUT counting
    //    toward `jc` (try_discard_one_binary_frame) — a control-frame flood would
    //    otherwise loop reading indefinitely. `jc` binary frames + a little slack,
    //    each at most WS_FRAME_MAX payload plus a 14-byte max header.
    const JUNK_PHASE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);
    let byte_budget = (jc as usize)
        .saturating_add(8)
        .saturating_mul(WS_FRAME_MAX + 14);
    let mut total_read = 0usize;
    let mut buf = [0u8; 2048];
    let mut discarded = 0u32;
    let deadline = tokio::time::sleep(JUNK_PHASE_TIMEOUT);
    tokio::pin!(deadline);
    // Discard exactly `jc` binary frames. The reframer buffers all raw bytes, so
    // any coalesced post-junk frame bytes stay in `reframer.buf` for the nonce /
    // data phase — nothing is over-consumed.
    while discarded < jc {
        // Consume any whole junk frames already buffered before reading more.
        while discarded < jc && reframer.try_discard_one_binary_frame()? {
            discarded += 1;
        }
        tokio::select! {
            _ = &mut deadline => return Err(io::Error::new(io::ErrorKind::TimedOut,"obfs ws junk: handshake timed out")),
            result = ws_handshake_controls(inner,reframer,masked) => result?,
        }
        if reframer.close_received {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        if discarded >= jc {
            break;
        }
        let n = tokio::select! {
            _ = &mut deadline => {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "obfs ws junk: handshake timed out",
                ));
            }
            r = inner.read(&mut buf) => r?,
        };
        if n == 0 {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
        }
        total_read = total_read.saturating_add(n);
        if total_read > byte_budget {
            return Err(io::Error::other("obfs ws junk: exceeded byte budget"));
        }
        reframer.feed(&buf[..n]);
    }
    Ok(())
}

// ── per-datagram obfs (UDP) ─────────────────────────────────────────────────
//
// UDP is message-oriented and lossy/reorderable, so the streaming TCP keystream
// (which must stay in lock-step) does not apply. Instead each datagram is
// self-contained: a fresh random 12-byte nonce prefix + `ChaCha20(key, nonce)`
// XOR of the payload. Stateless — a dropped/reordered datagram can't desync the
// rest. There is no nonce-exchange handshake (each datagram carries its own).

/// Seal one datagram: `[flag:1][nonce:12][ChaCha20(key,nonce) XOR payload]`.
///
/// The leading `flag` byte has the QUIC fixed bit (0x40) set and the long-header
/// bit (0x80) clear, so each datagram reads as a QUIC **short-header** packet
/// (`[flags][connection-id][protected payload]`) rather than a high-entropy
/// random blob from byte 0 — the 12-byte nonce doubles as a plausible QUIC
/// connection id (DPI-AUDIT tell 4.2). The flag's low bits are random (like a
/// real header after protection) and are ignored on open, so the two sides need
/// not agree on it.
pub fn obfs_datagram_seal(key: &[u8; 32], payload: &[u8]) -> Vec<u8> {
    let mut nonce = [0u8; NONCE_LEN];
    rand::Rng::fill_bytes(&mut rand::rng(), &mut nonce);
    let flag: u8 = 0x40 | (rand::random::<u8>() & 0x3f);
    let mut out = Vec::with_capacity(1 + NONCE_LEN + payload.len());
    out.push(flag);
    out.extend_from_slice(&nonce);
    let body_start = out.len();
    out.extend_from_slice(payload);
    cipher_from(key, &nonce).apply_keystream(&mut out[body_start..]);
    out
}

/// Open one sealed datagram, or `None` if it is too short / malformed.
pub fn obfs_datagram_open(key: &[u8; 32], datagram: &[u8]) -> Option<Vec<u8>> {
    if datagram.len() < 1 + NONCE_LEN {
        return None;
    }
    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&datagram[1..1 + NONCE_LEN]); // [0] = QUIC-shaped flag byte
    let mut body = datagram[1 + NONCE_LEN..].to_vec();
    cipher_from(key, &nonce).apply_keystream(&mut body);
    Some(body)
}

/// Open one sealed datagram in the caller's receive buffer.
///
/// The wire format is identical to [`obfs_datagram_open`]. Moving the encrypted body over its
/// small nonce prefix lets the UDP hot path reuse a pooled receive slot instead of allocating a
/// temporary `Vec` for every keyed-obfs datagram.
fn obfs_datagram_open_in_place(key: &[u8; 32], datagram: &mut [u8]) -> Option<usize> {
    if datagram.len() < 1 + NONCE_LEN {
        return None;
    }
    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&datagram[1..1 + NONCE_LEN]);
    let body_start = 1 + NONCE_LEN;
    let body_len = datagram.len() - body_start;
    datagram.copy_within(body_start.., 0);
    cipher_from(key, &nonce).apply_keystream(&mut datagram[..body_len]);
    Some(body_len)
}

/// A `tokio::net::UdpSocket` with transparent per-datagram obfs. When `key` is
/// `None` it is a pass-through, so the UDP data-plane code is written once and
/// works for both `fake-tls` and `obfs` wire modes. Mirrors the subset of the
/// socket API the handlers use (`send_to`/`recv_from` on the server, the
/// connected `send`/`recv` on the client).
pub struct ObfsUdp {
    #[cfg(all(target_os = "linux", feature = "server"))]
    probes: Option<std::sync::Arc<crate::protocol::pmtu::ProbeSender>>,
    // Written only for an asynchronous error on this exact connected socket.
    // No per-datagram atomic operation is added to the normal RX/TX path.
    #[cfg(any(feature = "client", test))]
    pmtu_error_mtu: std::sync::atomic::AtomicU32,
    sock: std::sync::Arc<tokio::net::UdpSocket>,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    source: Option<crate::transport_core::udp_source::LocalAddress>,
    key: Option<[u8; 32]>,
    #[cfg(all(target_os = "linux", any(feature = "client", test)))]
    connected_gso_unsupported: std::sync::atomic::AtomicBool,
    // Largest ordinary kernel hint seen on this connected path. An EMSGSIZE
    // from a fitting GSO group is evidence only when the route has shrunk.
    #[cfg(all(target_os = "linux", any(feature = "client", test)))]
    connected_mtu_high_water: std::sync::atomic::AtomicU32,
}

impl ObfsUdp {
    #[cfg(any(feature = "client", test))]
    pub(crate) fn retain_pmtu_error_mtu(&self, mtu: Option<u32>) {
        if let Some(mtu) = mtu.filter(|&mtu| {
            self.sock.peer_addr().is_ok_and(|peer| {
                mtu as usize
                    >= crate::protocol::data_frag::conservative_udp_payload_budget(peer.is_ipv6())
                        + if peer.is_ipv6() { 48 } else { 28 }
            })
        }) {
            self.pmtu_error_mtu
                .fetch_min(mtu, std::sync::atomic::Ordering::Relaxed);
        }
    }

    #[cfg(any(feature = "client", test))]
    pub(crate) fn pmtu_error_mtu(&self) -> Option<u32> {
        let mtu = self
            .pmtu_error_mtu
            .load(std::sync::atomic::Ordering::Relaxed);
        (mtu != u32::MAX).then_some(mtu)
    }

    #[cfg(feature = "client")]
    pub(crate) fn observed_path_mtu(&self) -> Option<u32> {
        let mtu = crate::protocol::pmtu::socket_path_mtu(&self.sock, self.peer_is_ipv6());
        #[cfg(target_os = "linux")]
        if let Some(mtu) = mtu {
            self.connected_mtu_high_water
                .fetch_max(mtu, std::sync::atomic::Ordering::Relaxed);
        }
        mtu
    }

    pub fn new(sock: tokio::net::UdpSocket, key: Option<[u8; 32]>) -> Self {
        Self::from_shared(std::sync::Arc::new(sock), key)
    }

    pub(crate) fn from_shared(
        sock: std::sync::Arc<tokio::net::UdpSocket>,
        key: Option<[u8; 32]>,
    ) -> Self {
        #[cfg(all(target_os = "linux", any(feature = "client", test)))]
        let initial_mtu = sock
            .peer_addr()
            .ok()
            .and_then(|peer| crate::protocol::pmtu::socket_path_mtu(&sock, peer.is_ipv6()))
            .unwrap_or(0);
        Self {
            sock,
            #[cfg(all(target_os = "linux", feature = "server"))]
            probes: None,
            #[cfg(any(feature = "client", test))]
            pmtu_error_mtu: std::sync::atomic::AtomicU32::new(u32::MAX),
            key,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            source: None,
            #[cfg(all(target_os = "linux", any(feature = "client", test)))]
            connected_gso_unsupported: std::sync::atomic::AtomicBool::new(false),
            #[cfg(all(target_os = "linux", any(feature = "client", test)))]
            connected_mtu_high_water: std::sync::atomic::AtomicU32::new(initial_mtu),
        }
    }

    #[cfg(target_os = "linux")]
    #[allow(dead_code)] // Server admission must fail if packet info cannot be enabled.
    pub(crate) fn server(sock: tokio::net::UdpSocket, key: Option<[u8; 32]>) -> io::Result<Self> {
        crate::transport_core::udp_source::enable(&sock)?;
        Ok(Self::new(sock, key))
    }

    #[cfg(target_os = "linux")]
    #[allow(dead_code)]
    pub(crate) fn reply_from(
        &self,
        source: crate::transport_core::udp_source::LocalAddress,
    ) -> Self {
        Self {
            sock: self.sock.clone(),
            #[cfg(all(target_os = "linux", feature = "server"))]
            probes: self.probes.clone(),
            #[cfg(any(feature = "client", test))]
            pmtu_error_mtu: std::sync::atomic::AtomicU32::new(u32::MAX),
            key: self.key,
            source: Some(source),
            #[cfg(all(target_os = "linux", any(feature = "client", test)))]
            connected_gso_unsupported: std::sync::atomic::AtomicBool::new(false),
            #[cfg(all(target_os = "linux", any(feature = "client", test)))]
            connected_mtu_high_water: std::sync::atomic::AtomicU32::new(0),
        }
    }

    #[cfg(target_os = "linux")]
    #[allow(dead_code)]
    pub(crate) fn has_source(
        &self,
        source: crate::transport_core::udp_source::LocalAddress,
    ) -> bool {
        self.source == Some(source)
    }

    #[cfg(all(target_os = "linux", feature = "server"))]
    pub(crate) fn with_probes(
        mut self,
        sender: std::sync::Arc<crate::protocol::pmtu::ProbeSender>,
    ) -> Self {
        self.probes = Some(sender);
        self
    }

    #[cfg(all(target_os = "linux", feature = "server"))]
    pub(crate) fn probe_path(
        &self,
    ) -> Option<(
        &crate::protocol::pmtu::ProbeSender,
        crate::transport_core::udp_source::LocalAddress,
    )> {
        Some((self.probes.as_deref()?, self.source?))
    }

    /// Two immutable views may refer to the same socket and local endpoint.
    #[cfg(target_os = "linux")]
    #[allow(dead_code)]
    pub(crate) fn same_path(&self, other: &Self) -> bool {
        std::sync::Arc::ptr_eq(&self.sock, &other.sock) && self.source == other.source
    }

    #[cfg(target_os = "linux")]
    #[allow(dead_code)]
    pub(crate) fn local_addr(&self) -> io::Result<std::net::SocketAddr> {
        let bound = self.sock.local_addr()?;
        Ok(self
            .source
            .map(|source| source.socket_addr(bound.port()))
            .unwrap_or(bound))
    }

    /// Borrow the underlying socket for getsockopt/setsockopt telemetry only.
    pub(crate) fn raw_socket(&self) -> &tokio::net::UdpSocket {
        &self.sock
    }

    /// Bytes [`obfs_datagram_seal`] adds, or 0 when this socket sends in the clear.
    /// The path-MTU probe needs it to know how much of the path its own framing eats.
    pub fn seal_overhead(&self) -> usize {
        if self.key.is_some() {
            OBFS_SEAL_OVERHEAD
        } else {
            0
        }
    }

    /// True when the peer is reached over IPv6 (40-byte header instead of 20).
    pub fn peer_is_ipv6(&self) -> bool {
        self.sock
            .peer_addr()
            .map(|a| a.is_ipv6())
            .unwrap_or_else(|_| self.sock.local_addr().map(|a| a.is_ipv6()).unwrap_or(false))
    }

    pub async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, std::net::SocketAddr)> {
        let (n, addr) = self.sock.recv_from(buf).await?;
        match &self.key {
            Some(k) => match obfs_datagram_open_in_place(k, &mut buf[..n]) {
                Some(m) => Ok((m, addr)),
                None => Ok((0, addr)), // malformed obfs frame → caller skips (n==0)
            },
            None => Ok((n, addr)),
        }
    }

    /// Receive into spare `BytesMut` capacity and open keyed obfs in place.
    pub async fn recv_buf_from(
        &self,
        buf: &mut BytesMut,
    ) -> io::Result<(usize, std::net::SocketAddr)> {
        let start = buf.len();
        let (n, addr) = self.sock.recv_buf_from(buf).await?;
        match &self.key {
            Some(key) => match obfs_datagram_open_in_place(key, &mut buf[start..start + n]) {
                Some(plain_len) => {
                    buf.truncate(start + plain_len);
                    Ok((plain_len, addr))
                }
                None => {
                    buf.truncate(start);
                    Ok((0, addr))
                }
            },
            None => Ok((n, addr)),
        }
    }

    pub async fn send_to(&self, data: &[u8], addr: std::net::SocketAddr) -> io::Result<usize> {
        let sealed;
        let wire = match &self.key {
            Some(key) => {
                sealed = obfs_datagram_seal(key, data);
                sealed.as_slice()
            }
            None => data,
        };
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if let Some(source) = self.source {
            return self
                .sock
                .async_io(tokio::io::Interest::WRITABLE, || {
                    crate::transport_core::udp_source::send(&self.sock, wire, addr, source)
                })
                .await;
        }
        self.sock.send_to(wire, addr).await
    }

    /// Non-blocking datagram send used by atomic control-path publication. Success means the
    /// complete datagram was accepted by the socket; `WouldBlock` leaves the caller's state
    /// transaction uncommitted and retryable.
    pub fn try_send_to(&self, data: &[u8], addr: std::net::SocketAddr) -> io::Result<()> {
        let sealed;
        let wire = match &self.key {
            Some(key) => {
                sealed = obfs_datagram_seal(key, data);
                sealed.as_slice()
            }
            None => data,
        };
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let sent = match self.source {
            Some(source) => self.sock.try_io(tokio::io::Interest::WRITABLE, || {
                crate::transport_core::udp_source::send(&self.sock, wire, addr, source)
            }),
            None => self.sock.try_send_to(wire, addr),
        };
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let sent = self.sock.try_send_to(wire, addr);
        match sent {
            Ok(sent) if sent == wire.len() => Ok(()),
            Ok(_) => Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "UDP socket accepted only part of one datagram",
            )),
            Err(error) => Err(error),
        }
    }

    pub async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.sock.recv(buf).await?;
        match &self.key {
            Some(k) => match obfs_datagram_open_in_place(k, &mut buf[..n]) {
                Some(m) => Ok(m),
                None => Ok(0),
            },
            None => Ok(n),
        }
    }

    /// Connected-socket counterpart of [`Self::recv_buf_from`].
    pub async fn recv_buf(&self, buf: &mut BytesMut) -> io::Result<usize> {
        let start = buf.len();
        let n = self.sock.recv_buf(buf).await?;
        match &self.key {
            Some(key) => match obfs_datagram_open_in_place(key, &mut buf[start..start + n]) {
                Some(plain_len) => {
                    buf.truncate(start + plain_len);
                    Ok(plain_len)
                }
                None => {
                    buf.truncate(start);
                    Ok(0)
                }
            },
            None => Ok(n),
        }
    }

    pub async fn send(&self, data: &[u8]) -> io::Result<usize> {
        match &self.key {
            Some(k) => self.sock.send(&obfs_datagram_seal(k, data)).await,
            None => self.sock.send(data).await,
        }
    }

    #[cfg(feature = "client")]
    pub(crate) fn try_send(&self, data: &[u8]) -> io::Result<usize> {
        match &self.key {
            Some(k) => self.sock.try_send(&obfs_datagram_seal(k, data)),
            None => self.sock.try_send(data),
        }
    }

    /// Batched counterpart of [`Self::recv_buf`] / [`Self::recv_buf_from`].
    ///
    /// Waits for readiness once, then takes every datagram already queued in a single
    /// `recvmmsg` (one `recv_from` per datagram on platforms without it). It never waits for
    /// the batch to fill, so this removes syscalls without adding latency.
    ///
    /// `slots` must be empty and hold spare capacity. On return the first `n` carry opened
    /// plaintext; a slot left empty is a malformed obfs frame the caller must skip, exactly as
    /// `n == 0` means today on the single-datagram path.
    #[cfg(any(feature = "client", test))]
    pub(crate) async fn recv_batch(
        &self,
        slots: &mut [BytesMut],
        mut addrs: Option<&mut [std::net::SocketAddr]>,
        scratch: &mut crate::transport_core::udp_batch::BatchScratch,
    ) -> io::Result<usize> {
        let received = self
            .sock
            // recvmmsg is one read operation that can return data or a
            // pending socket error. Match Tokio's recv READABLE | ERROR mask:
            // error-only readiness must not wait for another user datagram.
            .async_io(
                tokio::io::Interest::READABLE | tokio::io::Interest::ERROR,
                || {
                    crate::transport_core::udp_batch::recv_batch(
                        &self.sock,
                        &mut *slots,
                        addrs.as_deref_mut(),
                        scratch,
                    )
                },
            )
            .await?;
        self.open_batch(slots, received);
        Ok(received)
    }

    fn open_batch(&self, slots: &mut [BytesMut], received: usize) {
        if let Some(key) = &self.key {
            for slot in slots.iter_mut().take(received) {
                match obfs_datagram_open_in_place(key, &mut slot[..]) {
                    Some(plain_len) => slot.truncate(plain_len),
                    None => slot.clear(),
                }
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[allow(dead_code)] // Server receives an exact local endpoint for every datagram.
    pub(crate) async fn recv_batch_local(
        &self,
        slots: &mut [BytesMut],
        addrs: &mut [std::net::SocketAddr],
        scratch: &mut crate::transport_core::udp_batch::BatchScratch,
    ) -> io::Result<usize> {
        let received = self
            .sock
            .async_io(tokio::io::Interest::READABLE, || {
                crate::transport_core::udp_batch::recv_batch_local(
                    &self.sock, slots, addrs, scratch,
                )
            })
            .await?;
        self.open_batch(slots, received);
        Ok(received)
    }

    /// Batched counterpart of [`Self::send`] for a connected socket.
    ///
    /// Returns how many datagrams the kernel accepted; a short count is normal under pressure
    /// and the caller must retry the remainder. Sealing still happens per datagram, so keyed
    /// `obfs` behaves exactly as on the single-datagram path.
    #[cfg(any(
        test,
        all(feature = "client", any(target_os = "linux", target_os = "android"))
    ))]
    pub(crate) async fn send_batch(
        &self,
        datagrams: &[&[u8]],
        scratch: &mut crate::transport_core::udp_batch::BatchScratch,
    ) -> io::Result<usize> {
        let sealed: Option<Vec<Vec<u8>>> = self.key.as_ref().map(|key| {
            datagrams
                .iter()
                .map(|d| obfs_datagram_seal(key, d))
                .collect()
        });
        let sealed_refs: Option<Vec<&[u8]>> = sealed
            .as_ref()
            .map(|batch| batch.iter().map(Vec::as_slice).collect());
        let wire = sealed_refs.as_deref().unwrap_or(datagrams);
        self.sock
            .async_io(tokio::io::Interest::WRITABLE, || {
                use crate::transport_core::udp_batch;
                #[cfg(target_os = "linux")]
                if wire.len() > 1 {
                    if let Some(sent) = self.try_client_gso(wire, scratch)? {
                        return Ok(sent);
                    }
                }
                let sent = udp_batch::send_batch(&self.sock, wire, scratch)?;
                #[cfg(target_os = "linux")]
                scratch.note_client_send(sent, 0, 0);
                Ok(sent)
            })
            .await
    }

    /// Segment complete wire datagrams on a connected socket. If Linux rejects
    /// the aggregate, retry the same bytes via the ordinary datagram syscall.
    #[cfg(all(target_os = "linux", any(feature = "client", test)))]
    fn try_client_gso(
        &self,
        wire: &[&[u8]],
        scratch: &mut crate::transport_core::udp_batch::BatchScratch,
    ) -> io::Result<Option<usize>> {
        use crate::transport_core::udp_batch::{self, SegmentedSend};
        use std::sync::atomic::Ordering::Relaxed;

        if self.connected_gso_unsupported.load(Relaxed) {
            return Ok(None);
        }
        let result = if let Some((segment, count)) = udp_batch::segment_prefix(wire) {
            udp_batch::send_segments_to(&self.sock, &wire[..count], segment, None, None).map(
                |sent| {
                    Some(SegmentedSend {
                        requested: count,
                        sent,
                        gso_batches: 1,
                        gso_datagrams: sent,
                    })
                },
            )
        } else {
            udp_batch::send_mixed_segments_to(&self.sock, wire, None, None, scratch, wire.len())
        };
        match result {
            Ok(Some(batch)) => {
                debug_assert!(batch.sent <= batch.requested && batch.requested <= wire.len());
                scratch.note_client_send(batch.sent, batch.gso_datagrams, batch.gso_batches);
                Ok(Some(batch.sent))
            }
            Ok(None) => Ok(None),
            Err(error) if error.raw_os_error() == Some(libc::EMSGSIZE) => {
                let ipv6 = self.peer_is_ipv6();
                if let Some(mtu) = crate::protocol::pmtu::socket_path_mtu(&self.sock, ipv6) {
                    let smaller = mtu < self.connected_mtu_high_water.load(Relaxed);
                    let oversized = crate::protocol::pmtu::udp_payload_from_mtu(mtu, ipv6)
                        .is_some_and(|budget| wire.iter().any(|datagram| datagram.len() > budget));
                    // An aggregate size failure alone cannot establish a sticky ceiling.
                    if smaller || oversized {
                        self.retain_pmtu_error_mtu(Some(mtu));
                    }
                }
                Ok(None)
            }
            Err(error)
                if matches!(
                    error.raw_os_error(),
                    Some(
                        libc::EINVAL
                            | libc::ENOPROTOOPT
                            | libc::EOPNOTSUPP
                            | libc::ENOSYS
                            | libc::EIO
                    )
                ) =>
            {
                self.connected_gso_unsupported.store(true, Relaxed);
                log::debug!(target: "qeli_udp_gso", "client UDP GSO unavailable: {error}");
                Ok(None)
            }
            Err(error) => Err(error),
        }
    }

    /// Batched send for an unconnected server socket. All datagrams target one immutable
    /// egress snapshot, so a concurrent roaming commit applies to the next batch only.
    #[allow(dead_code)] // server-only in client/FFI feature builds
    pub(crate) async fn send_batch_to(
        &self,
        datagrams: &[&[u8]],
        peer: std::net::SocketAddr,
        scratch: &mut crate::transport_core::udp_batch::BatchScratch,
    ) -> io::Result<usize> {
        let sealed: Option<Vec<Vec<u8>>> = self.key.as_ref().map(|key| {
            datagrams
                .iter()
                .map(|datagram| obfs_datagram_seal(key, datagram))
                .collect()
        });
        let sealed_refs: Option<Vec<&[u8]>> = sealed
            .as_ref()
            .map(|batch| batch.iter().map(Vec::as_slice).collect());
        let wire = sealed_refs.as_deref().unwrap_or(datagrams);
        self.sock
            .async_io(tokio::io::Interest::WRITABLE, || {
                #[cfg(any(target_os = "linux", target_os = "android"))]
                if let Some(source) = self.source {
                    return crate::transport_core::udp_batch::send_batch_from(
                        &self.sock, wire, peer, source, scratch,
                    );
                }
                crate::transport_core::udp_batch::send_batch_to(&self.sock, wire, peer, scratch)
            })
            .await
    }

    /// Ask Linux to segment already queued datagrams while preserving their boundaries.
    /// Keep the ordinary batch path for sealed packets or batches without eligible groups.
    #[cfg(all(target_os = "linux", feature = "server"))]
    pub(crate) async fn send_segmented_to(
        &self,
        datagrams: &[&[u8]],
        peer: std::net::SocketAddr,
        scratch: &mut crate::transport_core::udp_batch::BatchScratch,
        mixed_limit: usize,
    ) -> io::Result<Option<crate::transport_core::udp_batch::SegmentedSend>> {
        use crate::transport_core::udp_batch::{self, SegmentedSend};

        if self.key.is_some() {
            return Ok(None);
        }
        let prefix = udp_batch::segment_prefix(datagrams);
        self.sock
            .async_io(tokio::io::Interest::WRITABLE, || {
                if let Some((segment, count)) = prefix {
                    let sent = udp_batch::send_segments_to(
                        &self.sock,
                        &datagrams[..count],
                        segment,
                        Some(peer),
                        self.source,
                    )?;
                    return Ok(Some(SegmentedSend {
                        requested: count,
                        sent,
                        gso_batches: 1,
                        gso_datagrams: sent,
                    }));
                }
                udp_batch::send_mixed_segments_to(
                    &self.sock,
                    datagrams,
                    Some(peer),
                    self.source,
                    scratch,
                    mixed_limit,
                )
            })
            .await
    }

    /// Raw fd of the underlying UDP socket — used by the client to toggle
    /// `IP_MTU_DISCOVER` (DF) around active path-MTU probing.
    #[cfg(unix)]
    pub fn as_raw_fd(&self) -> std::os::unix::io::RawFd {
        use std::os::unix::io::AsRawFd;
        self.sock.as_raw_fd()
    }

    /// Raw Winsock handle used only to toggle `IP_DONTFRAGMENT` around active PMTU probing.
    #[cfg(windows)]
    pub fn as_raw_socket(&self) -> std::os::windows::io::RawSocket {
        use std::os::windows::io::AsRawSocket;
        self.sock.as_raw_socket()
    }
}

fn seek_err(e: impl std::fmt::Debug) -> io::Error {
    io::Error::other(format!("obfs keystream exhausted: {:?}", e))
}

/// Read the peer's 12-byte nonce over the WS-framed stream (F3): the peer sends
/// the raw nonce as a single WS binary frame (NOT ChaCha20-encrypted — no
/// keystream exists yet). Consumes only the nonce frame; any coalesced post-nonce
/// wire bytes remain buffered in `reframer` for the data phase.
async fn read_ws_nonce<S: AsyncRead + AsyncWrite + Unpin>(
    inner: &mut S,
    reframer: &mut WsReframer,
    masked: bool,
) -> io::Result<[u8; NONCE_LEN]> {
    // Bound what an unauthenticated peer can impose here, exactly as `recv_junk_ws` does.
    // The nonce is ONE 12-byte binary frame, but control frames are consumed without
    // producing any, so a peer that never sends the nonce can keep this loop reading
    // forever. Two frames' worth of slack is far more than a legitimate client needs.
    // (Audit 2026-08-04, H-03.)
    let byte_budget = 2 * (WS_FRAME_MAX + 14);
    let mut total_read = 0usize;
    let mut buf = [0u8; 512];
    loop {
        reframer.drain_frames()?;
        ws_handshake_controls(inner, reframer, masked).await?;
        if reframer.close_received {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        if reframer.available() >= NONCE_LEN {
            let mut nonce = [0u8; NONCE_LEN];
            let n = reframer.read_pending(&mut nonce);
            debug_assert_eq!(n, NONCE_LEN);
            return Ok(nonce);
        }
        let n = inner.read(&mut buf).await?;
        if n == 0 {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
        }
        total_read = total_read.saturating_add(n);
        if total_read > byte_budget {
            return Err(io::Error::other(
                "obfs ws: nonce phase byte budget exceeded",
            ));
        }
        reframer.feed(&buf[..n]);
    }
}

/// XOR-obfuscated duplex stream used during the handshake phase.
pub struct ObfsStream<S> {
    inner: S,
    read_cipher: ChaCha20,
    write_cipher: ChaCha20,
    /// When `Some`, the post-nonce stream is carried as RFC-6455 WS binary frames
    /// (F3, `fronting=websocket` only). `masked` = this side masks its writes
    /// (`true` = client→server). `None` = raw continuous ChaCha20-XOR (as before).
    ws: Option<WsState>,
}

/// Per-connection WebSocket binary-framing state (F3), present only on the
/// `fronting=websocket` path. `masked` selects the write direction's MASK bit;
/// `reframer` holds cross-read parsing state seeded with any bytes buffered
/// during the handshake.
struct WsState {
    read: WsReadState,
    write: WsWriteState,
}

impl WsState {
    fn new(masked: bool, reframer: WsReframer) -> Self {
        let control_out = reframer.control_out.clone();
        Self {
            read: WsReadState {
                reframer,
                read_scratch: vec![0u8; WS_FRAME_MAX + 32],
            },
            write: WsWriteState {
                masked,
                out_buf: Vec::new(),
                out_off: 0,
                frame_payload: 0,
                payload_progress: Default::default(),
                error: None,
                sending_close: false,
                control_flushing: false,
                control_out,
            },
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> ObfsStream<S> {
    /// Client side: send our nonce, read the server's, derive keystreams. When
    /// `fronting` is set, a WebSocket Upgrade handshake is performed first (see
    /// the [`ws`] module) so the connection's first bytes survive FET heuristics.
    ///
    /// `awg` carries the AmneziaWG junk parameters (F2). When enabled with `jc>0`,
    /// `jc` junk records are exchanged immediately after the WS handshake (or after
    /// TCP connect when `fronting=false`) and before the nonce exchange. Both ends
    /// MUST be configured with the same `jc`.
    pub async fn connect(
        inner: S,
        key: &[u8; 32],
        fronting: bool,
        awg: AwgParams,
    ) -> io::Result<Self> {
        Self::connect_with_host(inner, key, fronting, awg, None).await
    }

    /// As [`connect`], but sets the WebSocket `Host:` header explicitly.
    ///
    /// Separate entry point so the seven existing test call sites keep working unchanged;
    /// the real client passes the connect hostname here. See `ws::build_request`.
    /// (Audit 2026-07-27, E2.)
    ///
    /// [`connect`]: ObfsStream::connect
    pub async fn connect_with_host(
        mut inner: S,
        key: &[u8; 32],
        fronting: bool,
        awg: AwgParams,
        host: Option<&str>,
    ) -> io::Result<Self> {
        if fronting {
            let (request, expected_accept) = ws::build_request_with_accept(host, key);
            inner.write_all(&request).await?;
            inner.flush().await?;
            let head = ws::read_head(&mut inner).await?;
            if !ws::validate_response(&head, &expected_accept) {
                return Err(io::Error::other(
                    "obfs ws: invalid or unbound protocol-switch response",
                ));
            }
        }
        let jc = awg.effective_jc();
        let (jmin, jmax) = awg.clamp_window();
        let mut reframer = WsReframer::with_expected_mask(false);
        // F2: client is the sender first — emit jc junk, then discard jc junk.
        if jc > 0 {
            if fronting {
                send_junk_ws(&mut inner, jc, jmin, jmax, true).await?;
                recv_junk_ws(&mut inner, jc, &mut reframer, true).await?;
            } else {
                send_junk_raw(&mut inner, jc, jmin, jmax).await?;
                recv_junk_raw(&mut inner, jc).await?;
            }
        }

        let mut local = [0u8; NONCE_LEN];
        rand::Rng::fill_bytes(&mut rand::rng(), &mut local);
        let peer: [u8; NONCE_LEN] = if fronting {
            // Nonce carried as a WS binary frame (masked: client→server).
            inner.write_all(&ws_encode_frames(&local, true)).await?;
            inner.flush().await?;
            read_ws_nonce(&mut inner, &mut reframer, true).await?
        } else {
            inner.write_all(&local).await?;
            inner.flush().await?;
            let mut p = [0u8; NONCE_LEN];
            inner.read_exact(&mut p).await?;
            p
        };
        Ok(Self {
            read_cipher: cipher_from(key, &peer),
            write_cipher: cipher_from(key, &local),
            ws: fronting.then(|| WsState::new(true, reframer)),
            inner,
        })
    }

    /// Server side: read the client's nonce, send ours, derive keystreams. When
    /// `fronting` is set, the client's WebSocket Upgrade request is consumed and a
    /// spec-correct `101 Switching Protocols` is sent before the nonce exchange.
    /// `awg` mirrors [`connect`](Self::connect); the server discards `jc` junk
    /// records then emits `jc` of its own before the nonce exchange.
    pub async fn accept(
        inner: S,
        key: &[u8; 32],
        fronting: bool,
        awg: AwgParams,
    ) -> io::Result<Self> {
        // Bound the WHOLE unauthenticated handshake (WS head + junk + nonce) with one
        // wall-clock deadline — a peer dribbling bytes (e.g. the byte-at-a-time WS head
        // read) would otherwise pin this accept task + socket open indefinitely (a pre-auth
        // slowloris). The junk sub-phase already had its own budget; this covers the rest.
        const ACCEPT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(20);
        match tokio::time::timeout(
            ACCEPT_TIMEOUT,
            Self::accept_inner(inner, key, fronting, awg),
        )
        .await
        {
            Ok(res) => res,
            Err(_) => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "obfs handshake timed out",
            )),
        }
    }

    async fn accept_inner(
        mut inner: S,
        key: &[u8; 32],
        fronting: bool,
        awg: AwgParams,
    ) -> io::Result<Self> {
        if fronting {
            let head = ws::read_head(&mut inner).await?;
            match ws::build_response(&head, key) {
                Some(resp) => {
                    inner.write_all(&resp).await?;
                    inner.flush().await?;
                }
                None => {
                    // Not an Upgrade to our endpoint: answer like an ordinary web server
                    // and close, instead of handing out a `101` that identifies us
                    // outright. A wrong path and a non-upgrade request get the SAME 404,
                    // so neither can be told from the other, nor from a real site.
                    // (Audit 2026-07-27 E1; audit 2026-08-04 M-06.)
                    let _ = inner.write_all(&ws::build_reject()).await;
                    let _ = inner.flush().await;
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "obfs ws: not an upgrade request for this endpoint",
                    ));
                }
            }
        }
        let jc = awg.effective_jc();
        let (jmin, jmax) = awg.clamp_window();
        let mut reframer = WsReframer::with_expected_mask(true);
        // F2: server is the receiver first — discard jc junk, then emit jc junk.
        if jc > 0 {
            if fronting {
                recv_junk_ws(&mut inner, jc, &mut reframer, false).await?;
                send_junk_ws(&mut inner, jc, jmin, jmax, false).await?;
            } else {
                recv_junk_raw(&mut inner, jc).await?;
                send_junk_raw(&mut inner, jc, jmin, jmax).await?;
            }
        }

        let peer: [u8; NONCE_LEN];
        let mut local = [0u8; NONCE_LEN];
        rand::Rng::fill_bytes(&mut rand::rng(), &mut local);
        if fronting {
            peer = read_ws_nonce(&mut inner, &mut reframer, false).await?;
            // Nonce carried as a WS binary frame (unmasked: server→client).
            inner.write_all(&ws_encode_frames(&local, false)).await?;
            inner.flush().await?;
        } else {
            let mut p = [0u8; NONCE_LEN];
            inner.read_exact(&mut p).await?;
            peer = p;
            inner.write_all(&local).await?;
            inner.flush().await?;
        }
        Ok(Self {
            read_cipher: cipher_from(key, &peer),
            write_cipher: cipher_from(key, &local),
            ws: fronting.then(|| WsState::new(false, reframer)),
            inner,
        })
    }
}

impl ObfsStream<TcpStream> {
    /// Split into independent halves for the reader-task / writer architecture.
    pub fn into_split(self) -> (ObfsReadHalf, ObfsWriteHalf) {
        let (r, w) = self.inner.into_split();
        // Partition the single WS state into read-side (reframer) and write-side
        // (mask + outbound buffer). Present only on the ws-fronting path.
        let (ws_read, ws_write) = match self.ws {
            Some(st) => (Some(st.read), Some(st.write)),
            None => (None, None),
        };
        (
            ObfsReadHalf {
                inner: r,
                cipher: self.read_cipher,
                ws: ws_read,
            },
            ObfsWriteHalf {
                inner: crate::protocol::stream_io::StallGuard::new(w),
                cipher: self.write_cipher,
                ws: ws_write,
            },
        )
    }
}

/// Idle writer hook for carrier control traffic; application bytes stay in the
/// existing writer. Pending is cancellation-safe: only owned wire bytes drain.
pub trait CarrierWriteControl: AsyncWrite + Unpin {
    /// Optional lower-I/O progress for buffered adapters; never a delivery ACK.
    fn write_progress(&self) -> Option<crate::protocol::stream_io::WriteProgress> {
        None
    }
    /// Input bytes belonging to complete WebSocket data frames accepted by
    /// the TCP socket. Distinct from wire progress used by the stall guard.
    fn framed_payload_progress(&self) -> Option<crate::protocol::stream_io::WriteProgress> {
        None
    }
    fn poll_control(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Pending
    }
}
impl CarrierWriteControl for OwnedWriteHalf {}
impl<T: AsyncRead + AsyncWrite + Unpin> CarrierWriteControl for tokio::io::WriteHalf<T> {}
impl CarrierWriteControl for tokio::io::DuplexStream {}
impl<W: CarrierWriteControl> CarrierWriteControl for crate::protocol::stream_io::StallGuard<W> {
    fn write_progress(&self) -> Option<crate::protocol::stream_io::WriteProgress> {
        Some(self.progress())
    }
    fn poll_control(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.inner_mut().poll_control(cx)
    }
}

/// A duplex carrier with owned halves used by the common TCP data plane.
pub trait SplitStream {
    type R: AsyncRead + Unpin + Send + 'static;
    type W: CarrierWriteControl + Unpin + Send + 'static;
    /// Apply the authenticated session batching policy before splitting the carrier.
    /// Non-batching carriers have nothing to configure.
    fn set_opportunistic_batching(&mut self, _enabled: bool) {}
    fn write_progress(&self) -> Option<crate::protocol::stream_io::WriteProgress> {
        None
    }
    #[cfg(all(target_os = "linux", feature = "experimental-peer-client"))]
    fn take_ack_socket(&mut self, _enabled: bool) -> Option<std::os::fd::OwnedFd> {
        None
    }
    fn split_io(self) -> (Self::R, Self::W);
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send + SplitStream + 'static> SplitStream
    for crate::protocol::stream_io::StallGuard<S>
{
    type R = tokio::io::ReadHalf<Self>;
    type W = crate::protocol::stream_io::StallGuard<tokio::io::WriteHalf<Self>>;
    fn write_progress(&self) -> Option<crate::protocol::stream_io::WriteProgress> {
        Some(self.progress())
    }
    fn set_opportunistic_batching(&mut self, enabled: bool) {
        self.inner_mut().set_opportunistic_batching(enabled);
    }
    fn split_io(self) -> (Self::R, Self::W) {
        let progress = self.progress();
        let (read, write) = tokio::io::split(self);
        (
            read,
            crate::protocol::stream_io::StallGuard::observing(write, Some(progress)),
        )
    }
}

impl SplitStream for TcpStream {
    type R = OwnedReadHalf;
    type W = OwnedWriteHalf;
    #[cfg(all(target_os = "linux", feature = "experimental-peer-client"))]
    fn take_ack_socket(&mut self, _enabled: bool) -> Option<std::os::fd::OwnedFd> {
        use std::os::fd::AsFd;
        _enabled
            .then(|| self.as_fd().try_clone_to_owned().ok())
            .flatten()
    }
    fn split_io(self) -> (OwnedReadHalf, OwnedWriteHalf) {
        self.into_split()
    }
}

impl SplitStream for ObfsStream<TcpStream> {
    type R = ObfsReadHalf;
    type W = ObfsWriteHalf;
    #[cfg(all(target_os = "linux", feature = "experimental-peer-client"))]
    fn take_ack_socket(&mut self, _enabled: bool) -> Option<std::os::fd::OwnedFd> {
        use std::os::fd::AsFd;
        _enabled
            .then(|| self.inner.as_fd().try_clone_to_owned().ok())
            .flatten()
    }
    fn split_io(self) -> (ObfsReadHalf, ObfsWriteHalf) {
        self.into_split()
    }
}

impl SplitStream for tokio::io::DuplexStream {
    type R = tokio::io::ReadHalf<Self>;
    type W = tokio::io::WriteHalf<Self>;

    fn split_io(self) -> (Self::R, Self::W) {
        tokio::io::split(self)
    }
}

/// XOR a freshly-read region of a `ReadBuf` in place (raw, non-WS path).
fn read_xor<R: AsyncRead + Unpin>(
    inner: &mut R,
    cipher: &mut ChaCha20,
    cx: &mut Context<'_>,
    buf: &mut ReadBuf<'_>,
) -> Poll<io::Result<()>> {
    let pre = buf.filled().len();
    ready!(Pin::new(inner).poll_read(cx, buf))?;
    let post = buf.filled().len();
    if post > pre {
        // Checked, not panicking: the IETF ChaCha20 keystream runs out after 256 GiB in
        // one direction, and `apply_keystream` PANICS there. The binary is built with
        // `panic = "abort"`, so on a long-lived high-volume session that took the whole
        // process down — every other connection with it — instead of dropping this one.
        // Surfacing an error lets the tunnel reconnect with a fresh nonce, which is what
        // the module doc has always promised (and what the WebSocket path already did).
        cipher
            .try_apply_keystream(&mut buf.filled_mut()[pre..post])
            .map_err(seek_err)?;
    }
    Poll::Ready(Ok(()))
}

/// Encrypt `buf`, write what the socket accepts, and rewind the keystream to
/// match exactly the bytes written (so partial writes never desync). Raw
/// (non-WS) path only.
fn write_xor<W: AsyncWrite + Unpin>(
    inner: &mut W,
    cipher: &mut ChaCha20,
    cx: &mut Context<'_>,
    buf: &[u8],
) -> Poll<io::Result<usize>> {
    if buf.is_empty() {
        return Poll::Ready(Ok(0));
    }
    let pos: u64 = cipher.try_current_pos().map_err(seek_err)?;
    let mut tmp = buf.to_vec();
    // Checked for the same reason as the read side: `try_current_pos` above only reports
    // where the keystream IS, it cannot stop this call from running off the end.
    cipher.try_apply_keystream(&mut tmp).map_err(seek_err)?;
    match Pin::new(inner).poll_write(cx, &tmp) {
        Poll::Ready(Ok(n)) => {
            cipher.try_seek(pos + n as u64).map_err(seek_err)?;
            Poll::Ready(Ok(n))
        }
        Poll::Pending => {
            cipher.try_seek(pos).map_err(seek_err)?;
            Poll::Pending
        }
        Poll::Ready(Err(e)) => {
            let _ = cipher.try_seek(pos);
            Poll::Ready(Err(e))
        }
    }
}

/// Read-side WS state carried by [`ObfsReadHalf`] / [`ObfsStream`] on the
/// `fronting=websocket` path.
struct WsReadState {
    reframer: WsReframer,
    read_scratch: Vec<u8>,
}

/// Write-side WS state carried by [`ObfsWriteHalf`] / [`ObfsStream`] on the
/// `fronting=websocket` path.
struct WsWriteState {
    masked: bool,
    out_buf: Vec<u8>,
    out_off: usize,
    /// Input bytes in the last buffered binary frame. Controls precede it
    /// and do not contribute to the count.
    frame_payload: usize,
    payload_progress: crate::protocol::stream_io::WriteProgress,
    error: Option<(io::ErrorKind, String)>,
    sending_close: bool,
    // Retain a cancelled Pending flush after the owned frame buffer drains.
    control_flushing: bool,
    /// Shared with the read half — see `WsReframer::control_out`.
    control_out: ControlQueue,
}

/// WS-framed read (F3): decode complete binary frames buffered in the reframer,
/// ChaCha20-decrypt their (unmasked) ciphertext payload into `buf`. When nothing
/// is buffered, read more raw wire bytes and reframe. Keystream is continuous
/// over payload bytes only.
fn ws_read<R: AsyncRead + Unpin>(
    inner: &mut R,
    cipher: &mut ChaCha20,
    ws: &mut WsReadState,
    cx: &mut Context<'_>,
    buf: &mut ReadBuf<'_>,
) -> Poll<io::Result<()>> {
    if buf.remaining() == 0 {
        return Poll::Ready(Ok(()));
    }
    loop {
        ws.reframer.drain_frames()?;
        if ws.reframer.available() > 0 && buf.remaining() > 0 {
            let want = ws.reframer.available().min(buf.remaining());
            let dst = buf.initialize_unfilled_to(want);
            let n = ws.reframer.read_pending(dst);
            // Guard keystream exhaustion (256 GiB one direction) — return a clean io::Error
            // (→ tunnel reconnects with a fresh nonce) instead of the panic apply_keystream
            // raises at the block-counter limit, which under panic=abort would take down the
            // whole server. Mirrors the raw write_xor path.
            cipher
                .try_apply_keystream(&mut dst[..n])
                .map_err(seek_err)?;
            buf.advance(n);
            return Poll::Ready(Ok(()));
        }
        {
            let mut q = ws
                .reframer
                .control_out
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if q.failed {
                return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
            }
            if q.closing {
                if q.sent {
                    return Poll::Ready(Ok(()));
                }
                q.reader = Some(cx.waker().clone());
                return Poll::Pending;
            }
        }
        // Need more wire bytes.
        let mut rb = ReadBuf::new(&mut ws.read_scratch);
        if let Err(e) = ready!(Pin::new(&mut *inner).poll_read(cx, &mut rb)) {
            ws.reframer.error = Some((e.kind(), e.to_string()));
            return Poll::Ready(Err(e));
        }
        let filled = rb.filled().len();
        if filled == 0 {
            if ws.reframer.has_incomplete_frame() {
                let e = io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "obfs ws: EOF in the middle of a frame or fragmented message",
                );
                ws.reframer.error = Some((e.kind(), e.to_string()));
                return Poll::Ready(Err(e));
            }
            // Clean EOF at a frame boundary.
            return Poll::Ready(Ok(()));
        }
        ws.reframer.feed(rb.filled());
    }
}

/// Drain only previously accepted bytes. A Pending result never accepts new plaintext.
fn ws_drain<W: AsyncWrite + Unpin>(
    inner: &mut W,
    ws: &mut WsWriteState,
    cx: &mut Context<'_>,
) -> Poll<io::Result<()>> {
    if let Some((kind, message)) = &ws.error {
        return Poll::Ready(Err(io::Error::new(*kind, message.clone())));
    }
    while ws.out_off < ws.out_buf.len() {
        match Pin::new(&mut *inner).poll_write(cx, &ws.out_buf[ws.out_off..]) {
            Poll::Ready(Ok(0)) => {
                let e = io::Error::new(
                    io::ErrorKind::WriteZero,
                    "obfs ws: socket write returned zero",
                );
                ws_failed(ws, &e);
                return Poll::Ready(Err(e));
            }
            Poll::Ready(Ok(n)) => ws.out_off += n,
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => {
                ws_failed(ws, &e);
                return Poll::Ready(Err(e));
            }
        }
    }
    // A receiver needs the entire WebSocket frame before it can read any
    // of its payload. Masking, framing and control bytes never count here.
    if ws.frame_payload != 0 {
        ws.payload_progress
            .advance(std::mem::take(&mut ws.frame_payload));
    }
    ws.out_buf.clear();
    ws.out_off = 0;
    Poll::Ready(Ok(()))
}

fn ws_queue_controls(ws: &mut WsWriteState) {
    let owed = {
        let mut q = ws.control_out.lock().unwrap_or_else(|e| e.into_inner());
        let owed = std::mem::take(&mut q.replies);
        if owed.iter().any(|(op, _)| *op == 8) {
            q.closing = true;
            ws.sending_close = true;
        }
        owed
    };
    ws.control_flushing |= !owed.is_empty();
    for (op, payload) in owed {
        ws.out_buf
            .extend_from_slice(&ws_encode_control(op, &payload, ws.masked));
    }
}

fn ws_failed(ws: &mut WsWriteState, e: &io::Error) {
    ws.error = Some((e.kind(), e.to_string()));
    let wake = {
        let mut q = ws.control_out.lock().unwrap_or_else(|e| e.into_inner());
        q.failed = true;
        q.reader.take()
    };
    if let Some(waker) = wake {
        waker.wake();
    }
}

fn ws_control<W: AsyncWrite + Unpin>(
    inner: &mut W,
    ws: &mut WsWriteState,
    cx: &mut Context<'_>,
) -> Poll<io::Result<()>> {
    if let Some((kind, message)) = &ws.error {
        return Poll::Ready(Err(io::Error::new(*kind, message.clone())));
    }
    let pending = {
        let mut q = ws.control_out.lock().unwrap_or_else(|e| e.into_inner());
        q.writer = Some(cx.waker().clone());
        !q.replies.is_empty()
            || (!q.sent && ws.sending_close)
            || ws.control_flushing
            || !ws.out_buf.is_empty()
    };
    if !pending {
        return Poll::Pending;
    }
    ws.control_flushing = true;
    ws_flush(inner, ws, cx)
}

/// Own at most one data frame. Report accepted plaintext immediately, including
/// under socket backpressure; callers may cancel a later Pending operation and
/// retry with a different slice. Flush/shutdown finish sending the owned bytes.
fn ws_write<W: AsyncWrite + Unpin>(
    inner: &mut W,
    cipher: &mut ChaCha20,
    ws: &mut WsWriteState,
    cx: &mut Context<'_>,
    buf: &[u8],
) -> Poll<io::Result<usize>> {
    if buf.is_empty() {
        return Poll::Ready(Ok(0));
    }
    ready!(ws_drain(inner, ws, cx))?;
    ws_queue_controls(ws);
    if ws
        .control_out
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .closing
    {
        ready!(ws_flush(inner, ws, cx))?;
        return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
    }
    let accepted = buf.len().min(WS_FRAME_MAX);
    let frame_start = ws.out_buf.len();
    let mask = ws.masked.then(|| rand::random::<u32>().to_ne_bytes());
    let payload = ws_append_frame(&mut ws.out_buf, &buf[..accepted], mask);
    if let Err(e) = cipher.try_apply_keystream(payload) {
        ws.out_buf.truncate(frame_start);
        let e = seek_err(e);
        ws_failed(ws, &e);
        return Poll::Ready(Err(e));
    }
    if let Some(key) = mask {
        ws_apply_mask(payload, key);
    }
    ws.frame_payload = accepted;
    match ws_drain(inner, ws, cx) {
        Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
        // The adapter now owns all `accepted` bytes, even if the socket parks.
        Poll::Ready(Ok(())) | Poll::Pending => Poll::Ready(Ok(accepted)),
    }
}

fn ws_flush<W: AsyncWrite + Unpin>(
    inner: &mut W,
    ws: &mut WsWriteState,
    cx: &mut Context<'_>,
) -> Poll<io::Result<()>> {
    ready!(ws_drain(inner, ws, cx))?;
    ws_queue_controls(ws);
    ready!(ws_drain(inner, ws, cx))?;
    if let Err(e) = ready!(Pin::new(&mut *inner).poll_flush(cx)) {
        ws_failed(ws, &e);
        return Poll::Ready(Err(e));
    }
    if ws.sending_close {
        if let Err(e) = ready!(Pin::new(&mut *inner).poll_shutdown(cx)) {
            ws_failed(ws, &e);
            return Poll::Ready(Err(e));
        }
        let wake = {
            let mut q = ws.control_out.lock().unwrap_or_else(|e| e.into_inner());
            q.sent = true;
            q.reader.take()
        };
        if let Some(waker) = wake {
            waker.wake();
        }
    }
    ws.control_flushing = false;
    Poll::Ready(Ok(()))
}

fn ws_shutdown<W: AsyncWrite + Unpin>(
    inner: &mut W,
    ws: &mut WsWriteState,
    cx: &mut Context<'_>,
) -> Poll<io::Result<()>> {
    ready!(ws_flush(inner, ws, cx))?;
    Pin::new(inner).poll_shutdown(cx)
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for ObfsStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match &mut this.ws {
            Some(st) => {
                if buf.remaining() == 0 {
                    return Poll::Ready(Ok(()));
                }
                loop {
                    let before = buf.filled().len();
                    let result = ws_read(
                        &mut this.inner,
                        &mut this.read_cipher,
                        &mut st.read,
                        cx,
                        buf,
                    );
                    match ws_control(&mut this.inner, &mut st.write, cx) {
                        Poll::Ready(Err(e)) => {
                            if buf.filled().len() > before {
                                return result;
                            }
                            return Poll::Ready(Err(e));
                        }
                        Poll::Ready(Ok(())) if result.is_pending() => continue,
                        _ => return result,
                    }
                }
            }
            None => read_xor(&mut this.inner, &mut this.read_cipher, cx, buf),
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ObfsStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        match &mut this.ws {
            Some(st) => ws_write(
                &mut this.inner,
                &mut this.write_cipher,
                &mut st.write,
                cx,
                buf,
            ),
            None => write_xor(&mut this.inner, &mut this.write_cipher, cx, buf),
        }
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match &mut this.ws {
            Some(st) => ws_flush(&mut this.inner, &mut st.write, cx),
            None => Pin::new(&mut this.inner).poll_flush(cx),
        }
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match &mut this.ws {
            Some(st) => ws_shutdown(&mut this.inner, &mut st.write, cx),
            None => Pin::new(&mut this.inner).poll_shutdown(cx),
        }
    }
}

/// Read half of a split [`ObfsStream`].
pub struct ObfsReadHalf {
    inner: OwnedReadHalf,
    cipher: ChaCha20,
    ws: Option<WsReadState>,
}

impl AsyncRead for ObfsReadHalf {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match &mut this.ws {
            Some(st) => ws_read(&mut this.inner, &mut this.cipher, st, cx, buf),
            None => read_xor(&mut this.inner, &mut this.cipher, cx, buf),
        }
    }
}

/// Write half of a split [`ObfsStream`].
pub struct ObfsWriteHalf {
    inner: crate::protocol::stream_io::StallGuard<OwnedWriteHalf>,
    cipher: ChaCha20,
    ws: Option<WsWriteState>,
}

impl CarrierWriteControl for ObfsWriteHalf {
    fn framed_payload_progress(&self) -> Option<crate::protocol::stream_io::WriteProgress> {
        self.ws.as_ref().map(|ws| ws.payload_progress.clone())
    }
    fn write_progress(&self) -> Option<crate::protocol::stream_io::WriteProgress> {
        Some(self.inner.progress())
    }
    fn poll_control(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let Some(ws) = &mut self.ws else {
            return Poll::Pending;
        };
        if ws
            .control_out
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .sent
        {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        ready!(ws_control(&mut self.inner, ws, cx))?;
        if ws
            .control_out
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .sent
        {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for ObfsWriteHalf {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        match &mut this.ws {
            Some(st) => ws_write(&mut this.inner, &mut this.cipher, st, cx, buf),
            None => write_xor(&mut this.inner, &mut this.cipher, cx, buf),
        }
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match &mut this.ws {
            Some(st) => ws_flush(&mut this.inner, st, cx),
            None => Pin::new(&mut this.inner).poll_flush(cx),
        }
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match &mut this.ws {
            Some(st) => ws_shutdown(&mut this.inner, st, cx),
            None => Pin::new(&mut this.inner).poll_shutdown(cx),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn q12r_request() -> (Vec<u8>, [u8; 32]) {
        let key = [0x5a; 32];
        (ws::build_request(Some("example.com"), &key), key)
    }
    fn q12r_response() -> (Vec<u8>, String) {
        let (request, key) = q12r_request();
        let response = ws::build_response(&request, &key).unwrap();
        let accept = String::from_utf8(response.clone())
            .unwrap()
            .lines()
            .find_map(|line| line.strip_prefix("Sec-WebSocket-Accept: "))
            .unwrap()
            .to_owned();
        (response, accept)
    }
    fn q12r_insert(head: &[u8], field: &str) -> Vec<u8> {
        let mut out = head[..head.len() - 2].to_vec();
        out.extend_from_slice(field.as_bytes());
        out.extend_from_slice(b"\r\n");
        out
    }
    #[test]
    fn q12r_request_critical_fields() {
        let (request, key) = q12r_request();
        let text = String::from_utf8(request).unwrap();
        for bad in [
            text.replace("Host: example.com\r\n", ""),
            text.replace("Sec-WebSocket-Version: 13\r\n", ""),
            text.replace("Sec-WebSocket-Version: 13", "Sec-WebSocket-Version: 12"),
            String::from_utf8(q12r_insert(text.as_bytes(), "Host: other\r\n")).unwrap(),
            String::from_utf8(q12r_insert(
                text.as_bytes(),
                "Sec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAA==\r\n",
            ))
            .unwrap(),
        ] {
            assert!(
                ws::build_response(bad.as_bytes(), &key).is_none(),
                "accepted {bad:?}"
            );
        }
    }
    #[test]
    fn q12r_request_grammar_and_body() {
        let (request, key) = q12r_request();
        let text = String::from_utf8(request).unwrap();
        for bad in [
            text.replace("HTTP/1.1", "HTTP/1.0"),
            text.replace("HTTP/1.1", "HTTP/1.1 extra"),
            text.replace("Upgrade:", "Upgrade :"),
            text.replace("Host:", " Host:"),
            text.replace("example.com", "example\0.com"),
            String::from_utf8(q12r_insert(text.as_bytes(), "Content-Length: 1\r\n")).unwrap(),
            String::from_utf8(q12r_insert(
                text.as_bytes(),
                "Transfer-Encoding: chunked\r\n",
            ))
            .unwrap(),
            text[..text.len() - 2].to_owned(),
        ] {
            assert!(
                ws::build_response(bad.as_bytes(), &key).is_none(),
                "accepted {bad:?}"
            );
        }
    }
    #[test]
    fn q12r_response_critical_fields() {
        let (response, accept) = q12r_response();
        for field in [
            format!("Sec-WebSocket-Accept: {accept}\r\n"),
            "Upgrade: other\r\n".into(),
            "Sec-WebSocket-Extensions: permessage-deflate\r\n".into(),
            "Sec-WebSocket-Protocol: unexpected\r\n".into(),
            "Content-Length: 1\r\n".into(),
            "Transfer-Encoding: chunked\r\n".into(),
        ] {
            assert!(
                !ws::validate_response(&q12r_insert(&response, &field), &accept),
                "accepted {field:?}"
            );
        }
    }
    #[test]
    fn q12r_response_grammar() {
        let (response, accept) = q12r_response();
        let text = String::from_utf8(response).unwrap();
        for bad in [
            text.replace("HTTP/1.1 101", "HTTP/1.1\t101"),
            text.replace("Upgrade:", "Upgrade :"),
            text.replace("Switching", "Switch\0ing"),
            text[..text.len() - 2].to_owned(),
        ] {
            assert!(
                !ws::validate_response(bad.as_bytes(), &accept),
                "accepted {bad:?}"
            );
        }
    }
    #[tokio::test]
    async fn q12r_head_cap_includes_terminator() {
        for length in [4096usize, 4097] {
            let mut wire = vec![b'x'; length - 4];
            wire.extend_from_slice(b"\r\n\r\n");
            let result = ws::read_head(&mut wire.as_slice()).await;
            assert_eq!(result.is_ok(), length == 4096, "head length {length}");
        }
    }
    #[test]
    fn q12r_rejects_nonminimal_u16_length() {
        let mut r = WsReframer::default();
        r.feed(&[0x82, 126, 0, 1, 7]);
        assert!(r.drain_frames().is_err());
    }
    #[test]
    fn q12r_rejects_nonminimal_u64_length() {
        let mut r = WsReframer::default();
        r.feed(&[0x82, 127, 0, 0, 0, 0, 0, 0, 0, 1, 7]);
        assert!(r.drain_frames().is_err());
    }
    #[test]
    fn q12r_preserves_payload_before_sticky_frame_error() {
        let mut r = WsReframer::default();
        r.feed(&[0x82, 3, 1, 2, 3, 0xf2, 0]);
        r.drain_frames()
            .expect("earlier completed payload must be delivered first");
        let mut got = [0; 2];
        assert_eq!(r.read_pending(&mut got), 2);
        assert_eq!(got, [1, 2]);
        r.drain_frames().unwrap();
        let mut tail = [0];
        r.read_pending(&mut tail);
        assert_eq!(tail, [3]);
        assert_eq!(
            r.drain_frames().unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        r.buf.clear();
        r.feed(&[0x82, 1, 4]);
        assert_eq!(
            r.drain_frames().unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(r.available(), 0);
    }
    #[tokio::test]
    async fn q12r_fragment_boundary_eof_is_error() {
        let mut inner = &[0x02, 1, 7][..];
        let mut state = WsReadState {
            reframer: WsReframer::default(),
            read_scratch: vec![0; 128],
        };
        let mut cipher = cipher_from(&[7; 32], &[9; NONCE_LEN]);
        let waker = q12_context();
        let mut cx = Context::from_waker(&waker);
        let mut dst = [0; 8];
        let mut out = ReadBuf::new(&mut dst);
        assert!(matches!(
            ws_read(&mut inner, &mut cipher, &mut state, &mut cx, &mut out),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(out.filled().len(), 1);
        for _ in 0..2 {
            let mut out = ReadBuf::new(&mut dst);
            assert!(
                matches!(ws_read(&mut inner, &mut cipher, &mut state, &mut cx, &mut out), Poll::Ready(Err(e)) if e.kind()==io::ErrorKind::UnexpectedEof)
            );
        }
    }

    #[test]
    fn q12r_valid_http_lists_obs_text_and_zero_body() {
        let (request, key) = q12r_request();
        let text = String::from_utf8(request).unwrap().replace(
            "Connection: Upgrade",
            "connection: keep-alive\r\nConnection: UpGrAdE",
        );
        let request = q12r_insert(text.as_bytes(), "Content-Length: 000\r\n");
        let mut request = request[..request.len() - 2].to_vec();
        request.extend_from_slice(b"X-Opaque: \xff\r\n\r\n");
        let response = ws::build_response(&request, &key).unwrap();
        let (_, accept) = q12r_response();
        // A new random client key has a new accept token; extract this response's token.
        let actual = String::from_utf8(response.clone())
            .unwrap()
            .lines()
            .find_map(|line| line.strip_prefix("Sec-WebSocket-Accept: "))
            .unwrap()
            .to_owned();
        assert!(ws::validate_response(&response, &actual));
        assert!(!ws::validate_response(&response, &format!("{accept}wrong")));
        assert!(ws::validate_response(
            &q12r_insert(&response, "Content-Length: 0\r\n"),
            &actual
        ));
        assert!(ws::build_response(
            &q12r_insert(&request, "Sec-WebSocket-Version: 13\r\n"),
            &key
        )
        .is_none());
        assert!(
            ws::build_response(&q12r_insert(&request, "Bad-Name:\r\n\nX-Test: x\r\n"), &key)
                .is_none()
        );
    }
    #[test]
    fn q12r_valid_fragmented_message_with_ping() {
        let mut r = WsReframer::default();
        for byte in [0x02, 1, 7, 0x89, 1, 9, 0x80, 1, 8] {
            r.feed(&[byte]);
            r.drain_frames().unwrap();
        }
        assert!(!r.has_incomplete_frame());
        let mut got = [0; 2];
        assert_eq!(r.read_pending(&mut got), 2);
        assert_eq!(got, [7, 8]);
        assert_eq!(r.control_out.lock().unwrap().replies, vec![(0xA, vec![9])]);
    }

    #[test]
    fn q12c_close_single_byte_rejected() {
        let mut r = WsReframer::default();
        r.feed(&[0x88, 1, 7]);
        assert!(r.drain_frames().is_err());
    }
    #[test]
    fn q12c_close_reserved_status_rejected() {
        for code in [
            0u16,
            999,
            1004,
            1005,
            1006,
            1015,
            1016,
            2999,
            5000,
            u16::MAX,
        ] {
            let mut r = WsReframer::default();
            let mut frame = vec![0x88, 2];
            frame.extend_from_slice(&code.to_be_bytes());
            r.feed(&frame);
            assert!(r.drain_frames().is_err(), "code {code}");
        }
    }
    #[test]
    fn q12c_close_invalid_utf8_rejected() {
        let mut r = WsReframer::default();
        r.feed(&[0x88, 3, 3, 232, 255]);
        assert!(r.drain_frames().is_err());
    }
    #[test]
    fn q12c_no_data_after_peer_close() {
        let mut r = WsReframer::default();
        r.feed(&[0x88, 0, 0x82, 1, 7]);
        r.drain_frames().unwrap();
        assert_eq!(r.available(), 0);
    }
    #[test]
    fn q12c_close_survives_full_pong_queue() {
        let mut r = WsReframer::default();
        for _ in 0..MAX_CONTROL_OUT {
            r.feed(&[0x89, 0]);
            r.drain_frames().unwrap();
        }
        r.feed(&[0x88, 0]);
        r.drain_frames().unwrap();
        assert!(r
            .control_out
            .lock()
            .unwrap()
            .replies
            .iter()
            .any(|(op, _)| *op == 8));
    }
    #[test]
    fn q12c_new_write_after_peer_close_rejected() {
        let waker = q12_context();
        let mut cx = Context::from_waker(&waker);
        let mut s = q12_stream(usize::MAX);
        s.ws.as_mut().unwrap().read.reframer.feed(&[0x88, 0]);
        s.ws.as_mut().unwrap().read.reframer.drain_frames().unwrap();
        assert!(matches!(
            Pin::new(&mut s).poll_write(&mut cx, b"forbidden"),
            Poll::Ready(Err(_))
        ));
        assert_eq!(s.inner.wire, vec![0x88, 0]);
    }
    async fn q12c_idle_control(op: u8) {
        let (inner, mut peer) = tokio::io::duplex(128);
        let mut s = ObfsStream {
            inner,
            read_cipher: cipher_from(&[7; 32], &[9; NONCE_LEN]),
            write_cipher: cipher_from(&[7; 32], &[9; NONCE_LEN]),
            ws: Some(WsState::new(false, WsReframer::default())),
        };
        let task = tokio::spawn(async move {
            let mut data = [0; 1];
            s.read(&mut data).await
        });
        peer.write_all(&[0x80 | op, 0]).await.unwrap();
        let mut reply = [0; 2];
        let result = tokio::time::timeout(
            std::time::Duration::from_millis(300),
            peer.read_exact(&mut reply),
        )
        .await;
        task.abort();
        let _ = task.await;
        assert!(result.is_ok(), "idle control response timed out");
        assert_eq!(reply, [if op == 9 { 0x8a } else { 0x88 }, 0]);
    }
    #[tokio::test]
    async fn q12c_idle_ping_answered_without_application_write() {
        q12c_idle_control(9).await;
    }
    #[tokio::test]
    async fn q12c_idle_close_answered_without_application_write() {
        q12c_idle_control(8).await;
    }

    #[test]
    fn q12c_valid_close_codes_and_reasons() {
        assert!(valid_ws_close(&[]));
        for code in [
            1000u16, 1001, 1002, 1003, 1007, 1008, 1009, 1010, 1011, 1012, 1013, 1014, 3000, 3999,
            4000, 4999,
        ] {
            let mut body = code.to_be_bytes().to_vec();
            body.extend_from_slice("reason: завершено".as_bytes());
            assert!(valid_ws_close(&body), "{code}");
        }
    }
    #[test]
    fn q12c_prior_data_drains_before_close_eof() {
        let waker = q12_context();
        let mut cx = Context::from_waker(&waker);
        let mut s = q12_stream(usize::MAX);
        s.ws.as_mut()
            .unwrap()
            .read
            .reframer
            .feed(&[0x82, 1, 7, 0x88, 0, 0x82, 1, 8]);
        let mut data = [0; 8];
        let mut buf = ReadBuf::new(&mut data);
        assert!(matches!(
            Pin::new(&mut s).poll_read(&mut cx, &mut buf),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(buf.filled().len(), 1);
        assert_eq!(s.inner.wire, vec![0x88, 0]);
        assert!(s.inner.shutdown);
        for _ in 0..2 {
            let mut buf = ReadBuf::new(&mut data);
            assert!(matches!(
                Pin::new(&mut s).poll_read(&mut cx, &mut buf),
                Poll::Ready(Ok(()))
            ));
            assert_eq!(buf.filled().len(), 0);
        }
    }
    #[test]
    fn q12c_close_backpressure_never_accepts_new_plaintext() {
        let waker = q12_context();
        let mut cx = Context::from_waker(&waker);
        let mut s = q12_stream(1);
        s.ws.as_mut().unwrap().read.reframer.feed(&[0x88, 0]);
        s.ws.as_mut().unwrap().read.reframer.drain_frames().unwrap();
        assert!(Pin::new(&mut s)
            .poll_write(&mut cx, b"cancel-this")
            .is_pending());
        s.inner.allowance = usize::MAX;
        assert!(
            matches!(Pin::new(&mut s).poll_write(&mut cx,b"changed-buffer"),Poll::Ready(Err(e)) if e.kind()==io::ErrorKind::BrokenPipe)
        );
        assert_eq!(s.inner.wire, vec![0x88, 0]);
        assert!(s.inner.shutdown);
    }
    async fn q12c_read_control<S: AsyncRead + Unpin>(peer: &mut S, masked: bool) -> (u8, Vec<u8>) {
        let mut head = [0; 2];
        tokio::time::timeout(
            std::time::Duration::from_secs(1),
            peer.read_exact(&mut head),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(head[1] & 128 != 0, masked);
        let n = usize::from(head[1] & 127);
        assert!(n <= 125);
        let mut mask = [0; 4];
        if masked {
            peer.read_exact(&mut mask).await.unwrap();
        }
        let mut body = vec![0; n];
        peer.read_exact(&mut body).await.unwrap();
        if masked {
            for (i, b) in body.iter_mut().enumerate() {
                *b ^= mask[i % 4];
            }
        }
        (head[0] & 15, body)
    }
    #[tokio::test]
    async fn q12c_split_idle_pong_close_and_eof() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (peer, accepted) = tokio::join!(
            TcpStream::connect(listener.local_addr().unwrap()),
            listener.accept()
        );
        let mut peer = peer.unwrap();
        let inner = accepted.unwrap().0;
        let s = ObfsStream {
            inner,
            read_cipher: cipher_from(&[7; 32], &[9; NONCE_LEN]),
            write_cipher: cipher_from(&[7; 32], &[9; NONCE_LEN]),
            ws: Some(WsState::new(false, WsReframer::with_expected_mask(true))),
        };
        let (mut r, mut w) = s.into_split();
        let reader = tokio::spawn(async move {
            let mut b = [0; 1];
            r.read(&mut b).await
        });
        let writer = tokio::spawn(async move {
            while std::future::poll_fn(|cx| w.poll_control(cx)).await.is_ok() {}
        });
        peer.write_all(&ws_encode_control(9, b"ping", true))
            .await
            .unwrap();
        assert_eq!(
            q12c_read_control(&mut peer, false).await,
            (10, b"ping".to_vec())
        );
        let close = b"\x03\xe8bye";
        peer.write_all(&ws_encode_control(8, close, true))
            .await
            .unwrap();
        assert_eq!(
            q12c_read_control(&mut peer, false).await,
            (8, close.to_vec())
        );
        let mut b = [0; 1];
        assert_eq!(
            tokio::time::timeout(std::time::Duration::from_secs(1), peer.read(&mut b))
                .await
                .unwrap()
                .unwrap(),
            0
        );
        assert_eq!(
            tokio::time::timeout(std::time::Duration::from_secs(1), reader)
                .await
                .unwrap()
                .unwrap()
                .unwrap(),
            0
        );
        tokio::time::timeout(std::time::Duration::from_secs(1), writer)
            .await
            .unwrap()
            .unwrap();
    }
    #[test]
    fn q12c_failed_close_wakes_waiting_reader() {
        struct Counter(std::sync::atomic::AtomicUsize);
        impl std::task::Wake for Counter {
            fn wake(self: std::sync::Arc<Self>) {
                self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
        }
        let wake = std::sync::Arc::new(Counter(std::sync::atomic::AtomicUsize::new(0)));
        let waker = std::task::Waker::from(wake.clone());
        let mut cx = Context::from_waker(&waker);
        let mut s = q12_stream(usize::MAX);
        let st = s.ws.as_mut().unwrap();
        st.read.reframer.feed(&[0x88, 0]);
        let mut data = [0; 1];
        let mut buf = ReadBuf::new(&mut data);
        assert!(ws_read(
            &mut s.inner,
            &mut s.read_cipher,
            &mut st.read,
            &mut cx,
            &mut buf
        )
        .is_pending());
        s.inner.failure = Some(io::ErrorKind::BrokenPipe);
        assert!(matches!(
            ws_control(&mut s.inner, &mut st.write, &mut cx),
            Poll::Ready(Err(_))
        ));
        assert!(wake.0.load(std::sync::atomic::Ordering::Relaxed) > 0);
        assert!(
            matches!(ws_read(&mut s.inner,&mut s.read_cipher,&mut st.read,&mut cx,&mut buf),Poll::Ready(Err(e)) if e.kind()==io::ErrorKind::BrokenPipe)
        );
    }
    #[tokio::test]
    async fn q12c_nonce_phase_answers_ping_in_both_directions() {
        for masked in [false, true] {
            let (mut inner, mut peer) = tokio::io::duplex(512);
            let task = tokio::spawn(async move {
                let mut r = WsReframer::with_expected_mask(!masked);
                read_ws_nonce(&mut inner, &mut r, masked).await
            });
            peer.write_all(&ws_encode_control(9, b"nonce-ping", !masked))
                .await
                .unwrap();
            assert_eq!(
                q12c_read_control(&mut peer, masked).await,
                (10, b"nonce-ping".to_vec())
            );
            peer.write_all(&ws_encode_frames(&[6; NONCE_LEN], !masked))
                .await
                .unwrap();
            assert_eq!(
                tokio::time::timeout(std::time::Duration::from_secs(1), task)
                    .await
                    .unwrap()
                    .unwrap()
                    .unwrap(),
                [6; NONCE_LEN]
            );
        }
    }
    #[tokio::test]
    async fn q12c_junk_phase_answers_close_before_error() {
        let (mut inner, mut peer) = tokio::io::duplex(512);
        let task = tokio::spawn(async move {
            let mut r = WsReframer::with_expected_mask(true);
            recv_junk_ws(&mut inner, 2, &mut r, false).await
        });
        peer.write_all(&ws_encode_control(8, b"", true))
            .await
            .unwrap();
        assert_eq!(q12c_read_control(&mut peer, false).await, (8, Vec::new()));
        assert_eq!(
            tokio::time::timeout(std::time::Duration::from_secs(1), task)
                .await
                .unwrap()
                .unwrap()
                .unwrap_err()
                .kind(),
            io::ErrorKind::UnexpectedEof
        );
    }
    #[test]
    fn q12c_bounded_pongs_retain_latest_payload() {
        let mut r = WsReframer::default();
        for i in 0..20 {
            r.feed(&ws_encode_control(9, &[i], false));
            r.drain_frames().unwrap();
        }
        let q = r.control_out.lock().unwrap();
        assert_eq!(q.replies.len(), MAX_CONTROL_OUT);
        assert_eq!(q.replies.last().unwrap(), &(10, vec![19]));
    }

    #[test]
    fn q12c_idle_control_retains_cancelled_flush() {
        let mut s = q12_stream(100);
        s.inner.flush_pending = true;
        s.ws.as_mut().unwrap().read.reframer.feed(&[0x89, 1, 7]);
        s.ws.as_mut().unwrap().read.reframer.drain_frames().unwrap();
        let waker = std::task::Waker::noop();
        let mut cx = Context::from_waker(waker);
        assert!(ws_control(&mut s.inner, &mut s.ws.as_mut().unwrap().write, &mut cx).is_pending());
        assert_eq!(s.inner.wire, [0x8a, 1, 7]);
        assert_eq!(s.inner.flush_calls, 1);
        s.inner.flush_pending = false;
        assert!(matches!(
            ws_control(&mut s.inner, &mut s.ws.as_mut().unwrap().write, &mut cx),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(s.inner.flush_calls, 2);
        assert_eq!(s.inner.wire, [0x8a, 1, 7]);
        assert!(ws_control(&mut s.inner, &mut s.ws.as_mut().unwrap().write, &mut cx).is_pending());
    }

    // Deterministic backpressure: a short prefix may reach the socket before it parks.
    #[derive(Default)]
    struct Q12Socket {
        wire: Vec<u8>,
        allowance: usize,
        shutdown: bool,
        failure: Option<io::ErrorKind>,
        flush_pending: bool,
        flush_calls: usize,
    }
    impl AsyncRead for Q12Socket {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }
    impl AsyncWrite for Q12Socket {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            let s = self.get_mut();
            if let Some(kind) = s.failure {
                return Poll::Ready(Err(kind.into()));
            }
            if s.allowance == 0 {
                return Poll::Pending;
            }
            let n = bytes.len().min(s.allowance);
            s.wire.extend_from_slice(&bytes[..n]);
            s.allowance -= n;
            Poll::Ready(Ok(n))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            let s = self.get_mut();
            s.flush_calls += 1;
            if s.flush_pending {
                Poll::Pending
            } else {
                Poll::Ready(Ok(()))
            }
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.get_mut().shutdown = true;
            Poll::Ready(Ok(()))
        }
    }
    fn q12_stream(allowance: usize) -> ObfsStream<Q12Socket> {
        ObfsStream {
            inner: Q12Socket {
                allowance,
                ..Q12Socket::default()
            },
            read_cipher: cipher_from(&[7; 32], &[9; NONCE_LEN]),
            write_cipher: cipher_from(&[7; 32], &[9; NONCE_LEN]),
            ws: Some(WsState::new(false, WsReframer::default())),
        }
    }
    fn q12_context() -> std::task::Waker {
        std::task::Waker::noop().clone()
    }
    fn q12_plaintext(wire: &[u8]) -> Vec<u8> {
        let mut rf = WsReframer::default();
        rf.feed(wire);
        rf.drain_frames().unwrap();
        let mut plain = vec![0; rf.available()];
        rf.read_pending(&mut plain);
        cipher_from(&[7; 32], &[9; NONCE_LEN])
            .try_apply_keystream(&mut plain)
            .unwrap();
        plain
    }
    #[test]
    fn q12_ws_backpressure_accepts_once_and_preserves_changed_buffer() {
        let waker = q12_context();
        let mut cx = Context::from_waker(&waker);
        let mut s = q12_stream(2);
        assert!(matches!(
            Pin::new(&mut s).poll_write(&mut cx, b"first-buffer"),
            Poll::Ready(Ok(12))
        ));
        // A cancelled Pending write has accepted none of this second buffer.
        assert!(Pin::new(&mut s)
            .poll_write(&mut cx, b"cancelled")
            .is_pending());
        s.inner.allowance = usize::MAX;
        assert!(matches!(
            Pin::new(&mut s).poll_write(&mut cx, b"B"),
            Poll::Ready(Ok(1))
        ));
        assert!(matches!(
            Pin::new(&mut s).poll_flush(&mut cx),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(q12_plaintext(&s.inner.wire), b"first-bufferB");
    }
    #[test]
    fn q12_ws_write_memory_is_bounded() {
        let waker = q12_context();
        let mut cx = Context::from_waker(&waker);
        let mut s = q12_stream(0);
        assert!(matches!(
            Pin::new(&mut s).poll_write(&mut cx, &vec![42; WS_FRAME_MAX * 4]),
            Poll::Ready(Ok(WS_FRAME_MAX))
        ));
        assert!(s.ws.as_ref().unwrap().write.out_buf.len() <= WS_FRAME_MAX + 14);
    }
    #[test]
    fn q12_ws_flush_sends_owed_pong_without_application_write() {
        let waker = q12_context();
        let mut cx = Context::from_waker(&waker);
        let mut s = q12_stream(2);
        s.ws.as_mut()
            .unwrap()
            .read
            .reframer
            .control_out
            .lock()
            .unwrap()
            .replies
            .push((0xA, b"ping".to_vec()));
        assert!(Pin::new(&mut s).poll_flush(&mut cx).is_pending());
        s.inner.allowance = usize::MAX;
        assert!(matches!(
            Pin::new(&mut s).poll_flush(&mut cx),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(s.inner.wire, ws_encode_control(0xA, b"ping", false));
    }
    #[test]
    fn q12_ws_shutdown_sends_owed_control_before_socket_shutdown() {
        let waker = q12_context();
        let mut cx = Context::from_waker(&waker);
        let mut s = q12_stream(0);
        s.ws.as_mut()
            .unwrap()
            .read
            .reframer
            .control_out
            .lock()
            .unwrap()
            .replies
            .push((8, Vec::new()));
        assert!(Pin::new(&mut s).poll_shutdown(&mut cx).is_pending());
        assert!(!s.inner.shutdown);
        s.inner.allowance = usize::MAX;
        assert!(matches!(
            Pin::new(&mut s).poll_shutdown(&mut cx),
            Poll::Ready(Ok(()))
        ));
        assert!(s.inner.shutdown);
        assert_eq!(s.inner.wire, ws_encode_control(8, b"", false));
    }
    #[test]
    fn q12_ws_empty_read_never_waits_for_network() {
        let waker = q12_context();
        let mut cx = Context::from_waker(&waker);
        let mut s = q12_stream(0);
        let mut rb = ReadBuf::new(&mut []);
        assert!(matches!(
            Pin::new(&mut s).poll_read(&mut cx, &mut rb),
            Poll::Ready(Ok(()))
        ));
    }

    #[test]
    fn q12_ws_partial_socket_failure_is_terminal() {
        let waker = q12_context();
        let mut cx = Context::from_waker(&waker);
        let mut s = q12_stream(2);
        assert!(matches!(
            Pin::new(&mut s).poll_write(&mut cx, b"accepted"),
            Poll::Ready(Ok(8))
        ));
        s.inner.failure = Some(io::ErrorKind::BrokenPipe);
        assert!(
            matches!(Pin::new(&mut s).poll_flush(&mut cx), Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::BrokenPipe)
        );
        let before = s.inner.wire.clone();
        s.inner.failure = None;
        s.inner.allowance = usize::MAX;
        assert!(
            matches!(Pin::new(&mut s).poll_write(&mut cx, b"later"), Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::BrokenPipe)
        );
        assert!(
            matches!(Pin::new(&mut s).poll_shutdown(&mut cx), Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::BrokenPipe)
        );
        assert_eq!(s.inner.wire, before);
        assert!(!s.inner.shutdown);
    }
    #[tokio::test]
    async fn q12_ws_record_roundtrip_under_backpressure() {
        use crate::protocol::stream_io::WriteAllFlush;
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let (a, b) = tokio::io::duplex(7);
            let key = derive_obfs_key("q12-backpressure");
            let payload: Vec<u8> = (0..WS_FRAME_MAX * 2 + 777)
                .map(|i| (i % 251) as u8)
                .collect();
            let expected = payload.clone();
            let server = tokio::spawn(async move {
                let mut s = ObfsStream::accept(b, &key, true, AwgParams::default())
                    .await
                    .unwrap();
                let mut got = vec![0; expected.len()];
                s.read_exact(&mut got).await.unwrap();
                assert_eq!(got, expected);
                s.write_all_flush(b"reply").await.unwrap();
                s.shutdown().await.unwrap();
            });
            let mut client = ObfsStream::connect(a, &key, true, AwgParams::default())
                .await
                .unwrap();
            client.write_all_flush(&payload).await.unwrap();
            let mut reply = [0; 5];
            client.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"reply");
            server.await.unwrap();
        })
        .await
        .expect("both directions must progress on a seven-byte socket buffer");
    }

    #[test]
    fn derive_key_is_deterministic_and_psk_sensitive() {
        assert_eq!(derive_obfs_key("secret"), derive_obfs_key("secret"));
        assert_ne!(derive_obfs_key("secret"), derive_obfs_key("other"));
    }

    #[tokio::test]
    async fn obfs_roundtrip_over_duplex() {
        // Wire two ObfsStreams back-to-back via an in-memory duplex and confirm
        // the plaintext survives, while the bytes on the wire are not the
        // plaintext (i.e. actually obfuscated).
        let key = derive_obfs_key("test-psk");
        let (a, b) = tokio::io::duplex(64 * 1024);

        let key_c = key;
        let cli = tokio::spawn(async move {
            let mut s = ObfsStream::connect(a, &key_c, false, AwgParams::default())
                .await
                .unwrap();
            s.write_all(b"hello-qeli-obfs").await.unwrap();
            s.flush().await.unwrap();
            let mut buf = [0u8; 5];
            s.read_exact(&mut buf).await.unwrap();
            buf
        });

        let mut srv = ObfsStream::accept(b, &key, false, AwgParams::default())
            .await
            .unwrap();
        let mut got = vec![0u8; 15];
        srv.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"hello-qeli-obfs");
        srv.write_all(b"world").await.unwrap();
        srv.flush().await.unwrap();

        assert_eq!(&cli.await.unwrap(), b"world");
    }

    #[test]
    fn udp_datagram_obfs_roundtrips_and_obscures() {
        let key = derive_obfs_key("udp-psk");
        let plain = b"the inner fake-tls record / AEAD packet bytes";
        let sealed = obfs_datagram_seal(&key, plain);
        // QUIC short-header shape: fixed bit set, long-header bit clear.
        assert_eq!(sealed[0] & 0xc0, 0x40);
        // wire bytes after flag+nonce are not the plaintext
        assert_ne!(&sealed[1 + NONCE_LEN..], &plain[..]);
        assert_eq!(sealed.len(), 1 + NONCE_LEN + plain.len());
        // round-trips
        assert_eq!(obfs_datagram_open(&key, &sealed).unwrap(), plain);
        let mut in_place = sealed.clone();
        let plain_len = obfs_datagram_open_in_place(&key, &mut in_place).unwrap();
        assert_eq!(plain_len, plain.len());
        assert_eq!(&in_place[..plain_len], plain);
        assert_eq!(in_place.len(), sealed.len());
        // two seals of the same payload differ (fresh nonce each time)
        assert_ne!(
            obfs_datagram_seal(&key, plain),
            obfs_datagram_seal(&key, plain)
        );
        // wrong key => garbage (not the plaintext)
        assert_ne!(
            obfs_datagram_open(&derive_obfs_key("other"), &sealed).unwrap(),
            plain
        );
        // too-short frame rejected
        assert!(obfs_datagram_open(&key, &[0u8; 4]).is_none());
    }

    #[tokio::test]
    async fn keyed_udp_batch_roundtrips_different_sizes() {
        let a = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let b = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        a.connect(b.local_addr().unwrap()).await.unwrap();
        b.connect(a.local_addr().unwrap()).await.unwrap();
        let key = derive_obfs_key("keyed-udp-batch");
        let sender = ObfsUdp::new(a, Some(key));
        let receiver = ObfsUdp::new(b, Some(key));
        let payloads: Vec<Vec<u8>> = (1..=8).map(|i| vec![i as u8; i * 137]).collect();

        let mut send_scratch = crate::transport_core::udp_batch::BatchScratch::new(
            crate::transport_core::udp_batch::MAX_BATCH,
        );
        let mut offset = 0;
        while offset < payloads.len() {
            let remaining: Vec<&[u8]> = payloads[offset..]
                .iter()
                .map(|payload| payload.as_slice())
                .collect();
            let sent = sender
                .send_batch(&remaining, &mut send_scratch)
                .await
                .unwrap();
            assert!(sent > 0, "a writable UDP socket must make progress");
            offset += sent;
        }

        let mut received = Vec::new();
        let mut receive_scratch = crate::transport_core::udp_batch::BatchScratch::new(
            crate::transport_core::udp_batch::MAX_BATCH,
        );
        while received.len() < payloads.len() {
            let mut slots: Vec<BytesMut> = (0..crate::transport_core::udp_batch::MAX_BATCH)
                .map(|_| BytesMut::with_capacity(4096))
                .collect();
            let count = receiver
                .recv_batch(&mut slots, None, &mut receive_scratch)
                .await
                .unwrap();
            received.extend(slots.into_iter().take(count));
        }
        for (actual, expected) in received.iter().zip(payloads.iter()) {
            assert_eq!(actual.as_ref(), expected.as_slice());
        }
    }

    #[tokio::test]
    async fn keyed_unconnected_udp_batch_roundtrips_different_sizes() {
        let raw_sender = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let raw_receiver = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer = raw_receiver.local_addr().unwrap();
        let key = derive_obfs_key("keyed-unconnected-udp-batch");
        let sender = ObfsUdp::new(raw_sender, Some(key));
        let receiver = ObfsUdp::new(raw_receiver, Some(key));
        let payloads: Vec<Vec<u8>> = (1..=8).map(|i| vec![i as u8; i * 127]).collect();

        let mut send_scratch = crate::transport_core::udp_batch::BatchScratch::new(
            crate::transport_core::udp_batch::MAX_BATCH,
        );
        let mut offset = 0;
        while offset < payloads.len() {
            let remaining: Vec<&[u8]> = payloads[offset..]
                .iter()
                .map(|payload| payload.as_slice())
                .collect();
            let sent = sender
                .send_batch_to(&remaining, peer, &mut send_scratch)
                .await
                .unwrap();
            assert!(sent > 0, "a writable UDP socket must make progress");
            offset += sent;
        }

        let mut received = Vec::new();
        let mut receive_scratch = crate::transport_core::udp_batch::BatchScratch::new(
            crate::transport_core::udp_batch::MAX_BATCH,
        );
        while received.len() < payloads.len() {
            let mut slots: Vec<BytesMut> = (0..crate::transport_core::udp_batch::MAX_BATCH)
                .map(|_| BytesMut::with_capacity(4096))
                .collect();
            let count = receiver
                .recv_batch(&mut slots, None, &mut receive_scratch)
                .await
                .unwrap();
            received.extend(slots.into_iter().take(count));
        }
        for (actual, expected) in received.iter().zip(payloads.iter()) {
            assert_eq!(actual.as_ref(), expected.as_slice());
        }
    }

    #[test]
    fn outer_datagram_tamper_is_rejected_by_inner_aead() {
        let packet_key = [0x5au8; 32];
        let mut sender = crate::protocol::packet::PacketCodec::new(packet_key);
        let inner = sender
            .encrypt_packet(b"authenticated tunnel payload", &[])
            .expect("inner AEAD encrypts");

        let obfs_key = derive_obfs_key("outer-camouflage-key");
        let mut wire = obfs_datagram_seal(&obfs_key, &inner);
        *wire.last_mut().expect("sealed datagram has a body") ^= 0x01;

        // The outer ChaCha20 layer is intentionally not an authentication boundary:
        // it opens to corrupted bytes. The mandatory inner AEAD is the boundary and
        // must reject those bytes instead of delivering modified tunnel plaintext.
        let corrupted_inner =
            obfs_datagram_open(&obfs_key, &wire).expect("outer shape remains parseable");
        assert_ne!(corrupted_inner, inner);
        let mut receiver = crate::protocol::packet::PacketCodec::new(packet_key);
        assert!(
            receiver.decrypt_packet(&corrupted_inner).is_err(),
            "tampered outer ciphertext must never become accepted inner plaintext"
        );
    }
    #[tokio::test]
    async fn wrong_psk_yields_garbage() {
        let (a, b) = tokio::io::duplex(64 * 1024);
        let kc = derive_obfs_key("psk-A");
        let cli = tokio::spawn(async move {
            let mut s = ObfsStream::connect(a, &kc, false, AwgParams::default())
                .await
                .unwrap();
            s.write_all(b"plaintext-payload").await.unwrap();
            s.flush().await.unwrap();
        });
        let mut srv = ObfsStream::accept(b, &derive_obfs_key("psk-B"), false, AwgParams::default())
            .await
            .unwrap();
        let mut got = vec![0u8; 17];
        srv.read_exact(&mut got).await.unwrap();
        assert_ne!(
            &got, b"plaintext-payload",
            "mismatched PSK must not decrypt"
        );
        cli.await.unwrap();
    }

    /// RFC 6455 §1.3 worked example: the canonical key must map to the canonical
    /// accept token, proving the inline SHA-1 + base64 are correct.
    #[test]
    fn ws_accept_matches_rfc6455_vector() {
        assert_eq!(
            ws::accept_token("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    /// An active prober must NOT be able to elicit `101 Switching Protocols`.
    ///
    /// The old server answered 101 to anything ending in a blank line and invented a
    /// random `Sec-WebSocket-Accept` when the key was missing — a one-request signature
    /// no real server produces. (Audit 2026-07-27, E1.)
    #[test]
    fn ws_upgrade_is_refused_unless_well_formed() {
        let key = derive_obfs_key("psk-ws");
        let p = ws::derive_path(&key);
        // Every vector carries the CORRECT endpoint path, so the header gate — and only
        // the header gate — is what is under test here.
        let bad: Vec<Vec<u8>> = vec![
            // A plain GET, i.e. `curl -i http://server:port/<path>`.
            format!("GET {p} HTTP/1.1\r\nHost: x\r\n\r\n").into_bytes(),
            // Upgrade without Connection.
            format!("GET {p} HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nSec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAA==\r\n\r\n").into_bytes(),
            // Connection without Upgrade.
            format!("GET {p} HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nSec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAA==\r\n\r\n").into_bytes(),
            // Everything but the key.
            format!("GET {p} HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n").into_bytes(),
            // A key that is not 16 bytes of base64.
            format!("GET {p} HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: c2hvcnQ=\r\n\r\n").into_bytes(),
            // Not a GET.
            format!("POST {p} HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAA==\r\n\r\n").into_bytes(),
        ];
        for head in &bad {
            assert!(
                ws::build_response(head, &key).is_none(),
                "must refuse: {}",
                String::from_utf8_lossy(&head[..head.len().min(40)])
            );
        }
        // The reject body must look like an ordinary web server, not an upgrade — and it
        // must be a 404 (what nginx says about a location that does not exist), never a
        // 400 (which nginx reserves for a request it could not parse). M-06.
        let rej = ws::build_reject();
        let text = String::from_utf8_lossy(&rej);
        assert!(text.starts_with("HTTP/1.1 404 Not Found\r\n"), "{text}");
        assert!(!text.contains("101 Switching Protocols"));
        assert!(!text.to_ascii_lowercase().contains("upgrade:"));
        assert!(text.contains("\r\nServer: nginx\r\n"));
        // nginx sends Date on every response; omitting it is itself distinguishing.
        assert!(
            text.contains("\r\nDate: ") && text.contains(" GMT\r\n"),
            "{text}"
        );

        // A genuine client request from build_request must still be accepted, and the
        // Accept token must be the spec value for its key (not a random one).
        let req = ws::build_request(Some("example.com"), &key);
        let resp = ws::build_response(&req, &key).expect("a real upgrade must be accepted");
        let resp_text = String::from_utf8_lossy(&resp);
        assert!(resp_text.starts_with("HTTP/1.1 101 "));
        let req_text = String::from_utf8_lossy(&req);
        let key = req_text
            .split("\r\n")
            .find_map(|l| l.strip_prefix("Sec-WebSocket-Key: "))
            .expect("request carries a key");
        assert!(resp_text.contains(&ws::accept_token(key)));
    }

    /// The `Host:` header must name the connect target, not an unrelated CDN.
    /// (Audit 2026-07-27, E2.)
    #[test]
    fn ws_host_header_follows_the_connect_hostname() {
        let key = derive_obfs_key("psk-ws");
        let req = String::from_utf8(ws::build_request(Some("vpn.example.com"), &key)).unwrap();
        assert!(
            req.contains("\r\nHost: vpn.example.com\r\n"),
            "explicit host must be used verbatim:\n{req}"
        );
        // Defensive legacy fallback never impersonates an unrelated public CDN.
        let fallback = String::from_utf8(ws::build_request(None, &key)).unwrap();
        assert!(fallback.contains("\r\nHost: localhost\r\n"));
        let ip = String::from_utf8(ws::build_request(Some("192.0.2.10"), &key)).unwrap();
        assert!(ip.contains("\r\nHost: 192.0.2.10\r\n"));
    }

    /// The endpoint path is PSK-derived, stable, and the ONLY target that upgrades.
    ///
    /// Before this gate the request-target was never examined, so a correct Upgrade to any
    /// random path came back `101` — a one-request identification of a server that claims
    /// to be nginx. (Audit 2026-08-04, M-06.)
    #[test]
    fn ws_upgrade_only_on_the_derived_path() {
        let key = derive_obfs_key("psk-ws");
        let other = derive_obfs_key("psk-different");
        let p = ws::derive_path(&key);

        // Stable for a given PSK, different for a different PSK, and long enough that the
        // request-line's printable run still clears the 20-byte FET exemption threshold.
        assert_eq!(p, ws::derive_path(&key), "path must be deterministic");
        assert_ne!(p, ws::derive_path(&other), "path must be PSK-bound");
        assert_eq!(p.len(), 25, "'/' + 24 url-safe base64 chars: {p}");
        assert!(p.starts_with('/'));
        assert!(p[1..]
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'));

        // Our own request is accepted; the same request aimed anywhere else is not.
        let good = ws::build_request(Some("example.com"), &key);
        assert!(ws::build_response(&good, &key).is_some());

        let head = String::from_utf8(good).unwrap();
        for wrong in ["/", "/aZ8k2Qx", "/ws", &ws::derive_path(&other)] {
            let probe = head.replacen(&format!("GET {p} "), &format!("GET {wrong} "), 1);
            assert!(
                ws::build_response(probe.as_bytes(), &key).is_none(),
                "must not upgrade on {wrong}"
            );
        }

        // A client built against a different PSK must not be upgraded either — that is the
        // same check from the other side.
        let foreign = ws::build_request(Some("example.com"), &other);
        assert!(ws::build_response(&foreign, &key).is_none());
    }

    /// A Ping flood must not grow the owed-reply queue without bound.
    ///
    /// The queue drains only on the write path, and during the pre-auth nonce exchange the
    /// write half does not exist yet — so before the cap a 2-byte Ping (`89 00`) bought a
    /// ~32-byte queue entry, ~16x amplification, from an unauthenticated peer.
    /// (Audit 2026-08-04, H-03.)
    #[test]
    fn ws_control_queue_is_capped() {
        let mut rf = WsReframer::default();
        // 10_000 minimal unmasked Pings — the parser does not require the MASK bit.
        let flood: Vec<u8> = std::iter::repeat_n([0x89u8, 0x00], 10_000)
            .flatten()
            .collect();
        rf.feed(&flood);
        rf.drain_frames()
            .expect("a Ping flood must parse, not error");

        let guard = rf.control_out.lock().unwrap();
        let owed = &guard.replies;
        assert!(
            owed.len() <= MAX_CONTROL_OUT,
            "owed replies must stay capped, got {}",
            owed.len()
        );
        // The frames themselves are still consumed, so the stream does not desync.
        assert_eq!(rf.available(), 0, "no Ping may deliver payload bytes");
    }

    /// A Ping arriving mid-session must not kill the tunnel on the next write.
    ///
    /// The owed Pong used to be flushed as its own batch with `pending_plain = 0`, so
    /// `ws_write` returned `Ok(0)` for a non-empty buffer — which `write_all` turns into
    /// `WriteZero`, and every writer loop treats as fatal. Two spliced bytes, or one honest
    /// keepalive from a WebSocket-aware proxy, ended the session. (Audit 2026-08-04, M-07.)
    #[tokio::test]
    async fn ws_write_commits_plaintext_even_with_a_pong_owed() {
        let (a, b) = tokio::io::duplex(64 * 1024);
        let key = derive_obfs_key("psk-ping");
        let srv = tokio::spawn({
            async move {
                let mut s = ObfsStream::accept(b, &key, true, AwgParams::default())
                    .await
                    .unwrap();
                let mut got = vec![0u8; 5];
                s.read_exact(&mut got).await.unwrap();
                got
            }
        });
        let mut cli = ObfsStream::connect(a, &key, true, AwgParams::default())
            .await
            .unwrap();

        // Owe a Pong, exactly as an inbound Ping would: the read half queues it and only
        // the write half can drain it.
        if let Some(ws) = cli.ws.as_mut() {
            ws.read
                .reframer
                .control_out
                .lock()
                .unwrap()
                .replies
                .push((0xA, b"keepalive".to_vec()));
        }

        // This write must SUCCEED and report all five bytes. Before the fix it returned
        // Ok(0) -> WriteZero and the tunnel was torn down here.
        cli.write_all(b"hello")
            .await
            .expect("a queued Pong must not fail the write");
        cli.flush().await.unwrap();
        assert_eq!(
            srv.await.unwrap(),
            b"hello",
            "payload must survive the Pong"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn ws_partial_batch_counts_only_records_from_complete_data_frames() {
        use crate::protocol::stream_io::{LegacySocketBatch, RecordizerSocketBatch};

        for masked in [false, true] {
            for complete_first_frame in [false, true] {
                for mux in [false, true] {
                    let pong = b"keepalive";
                    let control_wire = ws_encode_control(0xa, pong, masked).len();
                    let first_frame_wire = ws_frame_header(WS_FRAME_MAX, masked.then_some([0; 4]))
                        .len()
                        + WS_FRAME_MAX;
                    let capacity = control_wire
                        + if complete_first_frame {
                            first_frame_wire + 8
                        } else {
                            9_000
                        };
                    let (writer, mut peer) = tokio::io::duplex(capacity);
                    let key = [0x55; 32];
                    let nonce = [0x77; NONCE_LEN];
                    let ws = WsState::new(masked, WsReframer::default());
                    ws.write
                        .control_out
                        .lock()
                        .unwrap()
                        .replies
                        .push((0xa, pong.to_vec()));
                    let progress = ws.write.payload_progress.clone();
                    let mut stream = ObfsStream {
                        inner: writer,
                        read_cipher: cipher_from(&key, &nonce),
                        write_cipher: cipher_from(&key, &nonce),
                        ws: Some(ws),
                    };
                    let first = vec![1; 8_000];
                    let second = vec![2; 10_000];
                    let mut completed = Vec::new();
                    let stall = std::time::Duration::from_secs(1);
                    let result = if mux {
                        let mut batch = RecordizerSocketBatch::default();
                        batch.push(&first, 99);
                        batch.push(&second, 101);
                        tokio::time::timeout(
                            stall,
                            batch.flush_for_carrier(&mut stream, Some(&progress), |bytes| {
                                completed.push(bytes)
                            }),
                        )
                        .await
                    } else {
                        let mut batch = LegacySocketBatch::for_mode(Some("OBFS"));
                        batch.push(&first, 99);
                        batch.push(&second, 101);
                        tokio::time::timeout(
                            stall,
                            batch.flush_for_carrier(&mut stream, Some(&progress), |bytes| {
                                completed.push(bytes)
                            }),
                        )
                        .await
                    };
                    assert!(result.is_err());
                    let expected = if complete_first_frame {
                        WS_FRAME_MAX
                    } else {
                        0
                    };
                    assert_eq!(progress.snapshot(), expected as u64);
                    assert_eq!(
                        completed,
                        if complete_first_frame {
                            vec![99]
                        } else {
                            Vec::new()
                        }
                    );

                    drop(stream);
                    let mut wire = Vec::new();
                    peer.read_to_end(&mut wire).await.unwrap();
                    assert_eq!(wire.len(), capacity);
                    let mut reframer = WsReframer::with_expected_mask(masked);
                    reframer.feed(&wire);
                    reframer.drain_frames().unwrap();
                    assert_eq!(reframer.available(), expected);
                }
            }
        }
    }

    /// KNOWN-ANSWER TEST for the WebSocket endpoint path — the cross-language contract.
    ///
    /// The path moved from per-connection random to PSK-derived, and the server now REFUSES
    /// any other target. That makes it a flag day: if Rust, Kotlin, Swift and C# do not
    /// derive byte-identical strings, clients simply cannot connect, and the failure surfaces
    /// as a 404 with no hint that a KDF disagreed. The expected value below was computed from
    /// an INDEPENDENT implementation (plain HMAC-SHA256 HKDF, no shared code) and the C# port
    /// was checked against it; this pins the Rust side to the same answer. Every port carries
    /// the same vector in its own test suite. (Audit 2026-08-04.)
    #[test]
    fn ws_path_matches_the_cross_language_vector() {
        let key = derive_obfs_key("psk-ws");
        assert_eq!(
            hex_of(&key),
            "6630daf60dadd76bf73bc77b2edc26ebfc095add3b2353017dbbce64af5c1bf7",
            "the obfs key derivation itself must match, or the path vector proves nothing"
        );
        assert_eq!(ws::derive_path(&key), "/MbRynX_Dep3PMjEsfYYrLbLe");
    }

    fn hex_of(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    /// `http_date` must produce RFC 7231 IMF-fixdate for known instants.
    #[test]
    fn ws_http_date_matches_known_instants() {
        let at = |s: u64| std::time::UNIX_EPOCH + std::time::Duration::from_secs(s);
        // 1970-01-01T00:00:00Z was a Thursday.
        assert_eq!(ws::http_date(at(0)), "Thu, 01 Jan 1970 00:00:00 GMT");
        // 2001-09-09T01:46:40Z — the 1e9 epoch second, a Sunday.
        assert_eq!(
            ws::http_date(at(1_000_000_000)),
            "Sun, 09 Sep 2001 01:46:40 GMT"
        );
        // 2026-08-04T00:00:00Z, a Tuesday — exercises a leap-year-adjacent date.
        assert_eq!(
            ws::http_date(at(1_785_801_600)),
            "Tue, 04 Aug 2026 00:00:00 GMT"
        );
        // 2024-02-29T23:59:59Z — the leap day itself, a Thursday.
        assert_eq!(
            ws::http_date(at(1_709_251_199)),
            "Thu, 29 Feb 2024 23:59:59 GMT"
        );
    }

    /// A `Ping` must be answered with a `Pong` carrying the same payload, and a `Close`
    /// with a `Close` — the reframer used to swallow both. (Audit 2026-07-27, E3.)
    #[test]
    fn ws_control_frames_are_answered() {
        let mut rf = WsReframer::default();
        // Server-side view: a client frame is masked.
        let payload = b"keepalive-42";
        let mut ping = vec![0x89u8, 0x80 | payload.len() as u8];
        let mask = [0x11u8, 0x22, 0x33, 0x44];
        ping.extend_from_slice(&mask);
        for (i, &b) in payload.iter().enumerate() {
            ping.push(b ^ mask[i % 4]);
        }
        rf.feed(&ping);
        rf.drain_frames().expect("control frame parses");

        let owed = std::mem::take(&mut rf.control_out.lock().unwrap().replies);
        assert_eq!(owed.len(), 1, "a Ping must queue exactly one reply");
        assert_eq!(owed[0].0, 0xA, "reply opcode must be Pong");
        assert_eq!(owed[0].1, payload, "Pong must echo the Ping payload");

        // The encoded server->client Pong is unmasked, FIN set, opcode 0xA.
        let frame = ws_encode_control(owed[0].0, &owed[0].1, false);
        assert_eq!(frame[0], 0x8A);
        assert_eq!(frame[1] as usize, payload.len());
        assert_eq!(&frame[2..], payload);

        // A Close is echoed once, and only once.
        let mut rf2 = WsReframer::default();
        let close = [0x88u8, 0x02, 0x03, 0xE8]; // status 1000
        rf2.feed(&close);
        rf2.feed(&close);
        rf2.drain_frames().unwrap();
        let owed2 = std::mem::take(&mut rf2.control_out.lock().unwrap().replies);
        assert_eq!(owed2.len(), 1, "Close must be answered exactly once");
        assert_eq!(owed2[0].0, 0x8);
    }

    /// The client's first bytes (the WS Upgrade request) must satisfy at least one
    /// GFW "fully encrypted traffic" exemption so the connection is not dropped.
    /// We assert all three of the printable-based exemptions hold.
    #[test]
    fn ws_request_passes_fet_exemptions() {
        let printable = |b: u8| (0x20..=0x7e).contains(&b);
        // The path is PSK-derived now, so vary the KEY as well as the host: the exemptions
        // must hold for every deployment, not just for one lucky path. (Audit 2026-08-04.)
        for i in 0..64 {
            let key = derive_obfs_key(&format!("psk-fet-{i}"));
            // Both hostname and literal-IP connect targets must satisfy the exemptions.
            let req = if rand::random::<bool>() {
                ws::build_request(Some("vpn.example.com"), &key)
            } else {
                ws::build_request(Some("192.0.2.10"), &key)
            };
            // Ex2: first 6 bytes printable ("GET /x").
            assert!(
                req[..6].iter().all(|&b| printable(b)),
                "first 6 not printable"
            );
            // Ex3: >50% of bytes printable.
            let frac = req.iter().filter(|&&b| printable(b)).count() as f64 / req.len() as f64;
            assert!(frac > 0.5, "printable fraction {frac} <= 0.5");
            // Ex4: a contiguous printable run > 20.
            let mut run = 0usize;
            let mut max_run = 0usize;
            for &b in &req {
                if printable(b) {
                    run += 1;
                    max_run = max_run.max(run);
                } else {
                    run = 0;
                }
            }
            assert!(max_run > 20, "longest printable run {max_run} <= 20");
        }
    }

    #[tokio::test]
    async fn obfs_fronting_roundtrip() {
        // With fronting on both ends, the WS handshake completes and the obfs
        // payload still round-trips.
        let key = derive_obfs_key("front-psk");
        let (a, b) = tokio::io::duplex(64 * 1024);
        let kc = key;
        let cli = tokio::spawn(async move {
            let mut s = ObfsStream::connect(a, &kc, true, AwgParams::default())
                .await
                .unwrap();
            s.write_all(b"fronted-payload").await.unwrap();
            s.flush().await.unwrap();
        });
        let mut srv = ObfsStream::accept(b, &key, true, AwgParams::default())
            .await
            .unwrap();
        let mut got = vec![0u8; 15];
        srv.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"fronted-payload");
        cli.await.unwrap();
    }

    // ── F3: WebSocket binary-framing tests ───────────────────────────────────

    #[test]
    fn ws_mask_matches_scalar_at_unaligned_offsets_and_frame_boundaries() {
        let mask = [0x12, 0x34, 0x56, 0x78];
        for len in (0..=17).chain([125, 126, 127, 128, WS_FRAME_MAX - 1, WS_FRAME_MAX]) {
            let input: Vec<_> = (0..len).map(|i| i as u8).collect();
            for offset in 0..4 {
                let mut out = vec![0x5a; offset];
                let payload = ws_append_frame(&mut out, &input, Some(mask));
                ws_apply_mask(payload, mask);
                let mut expected = vec![0x5a; offset];
                expected.extend_from_slice(&ws_frame_header(len, Some(mask)));
                expected.extend(input.iter().enumerate().map(|(i, b)| b ^ mask[i % 4]));
                assert_eq!(out, expected);
            }
        }
    }

    #[test]
    fn ws_coalesced_frames_restart_mask_after_partially_consumed_payload() {
        let mut r = WsReframer::with_expected_mask(true);
        let mut wire = Vec::new();
        for (data, mask) in [(b"abc".as_slice(), [1, 2, 3, 4]), (b"defghi", [9, 8, 7, 6])] {
            wire.extend_from_slice(&ws_frame_header(data.len(), Some(mask)));
            wire.extend(data.iter().enumerate().map(|(i, b)| b ^ mask[i % 4]));
        }
        r.feed(&wire[..10]);
        r.drain_frames().unwrap();
        let mut got = [0; 9];
        assert_eq!(r.read_pending(&mut got[..1]), 1);
        r.feed(&wire[10..]);
        r.drain_frames().unwrap();
        assert_eq!(r.read_pending(&mut got[1..]), 8);
        assert_eq!(&got, b"abcdefghi");
    }

    #[test]
    fn ws_read_keeps_filled_prefix_and_continues_into_next_buffer() {
        let mut s = q12_stream(usize::MAX);
        s.ws.as_mut().unwrap().write.masked = true;
        let waker = q12_context();
        let mut cx = Context::from_waker(&waker);
        assert!(matches!(
            Pin::new(&mut s).poll_write(&mut cx, b"abcdef"),
            Poll::Ready(Ok(6))
        ));
        s.ws.as_mut().unwrap().read.reframer.feed(&s.inner.wire);
        let mut first = [0; 5];
        let mut rb = ReadBuf::new(&mut first);
        rb.put_slice(b"xx");
        assert!(matches!(
            Pin::new(&mut s).poll_read(&mut cx, &mut rb),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(rb.filled(), b"xxabc");
        let mut second = [0; 7];
        let mut rb = ReadBuf::new(&mut second);
        assert!(matches!(
            Pin::new(&mut s).poll_read(&mut cx, &mut rb),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(rb.filled(), b"def");
    }

    /// MANDATORY cross-language vector (F3 masking layer): post-cipher bytes
    /// `[0x01,0x02,0x03]` with mask `[0xAA,0xBB,0xCC,0xDD]` MUST emit exactly
    /// `[0x82,0x83,0xAA,0xBB,0xCC,0xDD,0xAB,0xB9,0xCF]`. Built by hand (not via
    /// `ws_encode_frames`, which uses a random mask) to pin the wire byte-for-byte.
    #[test]
    fn ws_masking_vector_matches_spec() {
        let cipher_bytes = [0x01u8, 0x02, 0x03];
        let mask = [0xAAu8, 0xBB, 0xCC, 0xDD];
        let mut frame = ws_frame_header(cipher_bytes.len(), Some(mask));
        for (i, &b) in cipher_bytes.iter().enumerate() {
            frame.push(b ^ mask[i % 4]);
        }
        assert_eq!(
            frame,
            vec![0x82, 0x83, 0xAA, 0xBB, 0xCC, 0xDD, 0xAB, 0xB9, 0xCF]
        );
    }

    /// The header encoder must pick the correct length form (7-bit / 16-bit /
    /// 64-bit) and set the MASK bit only when a mask is supplied.
    #[test]
    fn ws_frame_header_length_forms() {
        // <=125 → single length byte, no mask.
        assert_eq!(ws_frame_header(5, None), vec![0x82, 0x05]);
        // masked small.
        let h = ws_frame_header(5, Some([1, 2, 3, 4]));
        assert_eq!(h, vec![0x82, 0x85, 1, 2, 3, 4]);
        // 126..=65535 → 126 + u16 BE.
        assert_eq!(ws_frame_header(200, None), vec![0x82, 126, 0x00, 0xC8]);
        // >65535 → 127 + u64 BE (read-only path; writer caps at WS_FRAME_MAX).
        assert_eq!(
            ws_frame_header(70000, None),
            vec![0x82, 127, 0, 0, 0, 0, 0, 0x01, 0x11, 0x70]
        );
    }

    /// A WS binary stream must round-trip through the stateful [`WsReframer`] even
    /// when the wire is delivered ONE BYTE AT A TIME (adversarial chunking that
    /// splits every frame header across reads).
    #[test]
    fn ws_reframer_roundtrip_byte_at_a_time() {
        // Two masked frames carrying known payloads.
        let p1 = b"the-first-frame-payload".to_vec();
        let p2 = vec![0x00u8, 0xFF, 0x10, 0x20, 0x30, 0x40];
        let mut wire = ws_encode_frames(&p1, true);
        wire.extend_from_slice(&ws_encode_frames(&p2, true));

        let mut rf = WsReframer::default();
        for b in &wire {
            rf.feed(std::slice::from_ref(b));
            rf.drain_frames().unwrap();
        }
        let mut out = vec![0u8; p1.len() + p2.len()];
        let n = rf.read_pending(&mut out);
        assert_eq!(n, p1.len() + p2.len());
        let mut expect = p1.clone();
        expect.extend_from_slice(&p2);
        assert_eq!(out, expect);
    }

    /// Unmasked (server→client) frames round-trip too, and coalesced reads (a
    /// whole multi-frame batch delivered in one `feed`) are handled.
    #[test]
    fn ws_reframer_unmasked_and_coalesced() {
        let p = b"server-to-client-unmasked".to_vec();
        let wire = ws_encode_frames(&p, false);
        // Server→client frames carry no mask bytes.
        assert_eq!(wire[1] & 0x80, 0, "server frame must not set MASK bit");
        let mut rf = WsReframer::default();
        rf.feed(&wire);
        rf.drain_frames().unwrap();
        let mut out = vec![0u8; p.len()];
        assert_eq!(rf.read_pending(&mut out), p.len());
        assert_eq!(out, p);
    }

    #[test]
    fn ws_reframer_enforces_mask_direction_and_fragment_state() {
        let payload = b"direction";
        let masked = ws_encode_frames(payload, true);
        let unmasked = ws_encode_frames(payload, false);

        let mut server = WsReframer::with_expected_mask(true);
        server.feed(&unmasked);
        assert!(
            server.drain_frames().is_err(),
            "server must reject an unmasked client frame"
        );

        let mut client = WsReframer::with_expected_mask(false);
        client.feed(&masked);
        assert!(
            client.drain_frames().is_err(),
            "client must reject a masked server frame"
        );

        let mut fragments = WsReframer::default();
        fragments.feed(&[0x00, 0x00]);
        assert!(
            fragments.drain_frames().is_err(),
            "orphan continuation must be rejected"
        );

        let mut truncated = WsReframer::with_expected_mask(false);
        truncated.feed(&[0x82, 0x05, b'a']);
        truncated.drain_frames().unwrap();
        assert!(truncated.has_incomplete_frame());
    }

    /// End-to-end fronted round-trip over the WS-framed data plane, with a large
    /// payload that forces multi-frame chunking (`> WS_FRAME_MAX`).
    #[tokio::test]
    async fn ws_fronting_large_payload_roundtrip() {
        let key = derive_obfs_key("ws-big-psk");
        let (a, b) = tokio::io::duplex(1024 * 1024);
        let payload: Vec<u8> = (0..(WS_FRAME_MAX * 2 + 777) as u32)
            .map(|i| (i % 251) as u8)
            .collect();
        let expect = payload.clone();
        let kc = key;
        let cli = tokio::spawn(async move {
            let mut s = ObfsStream::connect(a, &kc, true, AwgParams::default())
                .await
                .unwrap();
            s.write_all(&payload).await.unwrap();
            s.flush().await.unwrap();
        });
        let mut srv = ObfsStream::accept(b, &key, true, AwgParams::default())
            .await
            .unwrap();
        let mut got = vec![0u8; expect.len()];
        srv.read_exact(&mut got).await.unwrap();
        assert_eq!(got, expect);
        cli.await.unwrap();
    }

    // ── F2: AmneziaWG junk tests ─────────────────────────────────────────────

    /// Non-websocket junk round-trip: with `jc>0`, the sender emits `jc`
    /// `[u16 len][bytes]` junk records and the receiver discards exactly `jc`,
    /// after which the real payload still round-trips.
    #[tokio::test]
    async fn awg_junk_roundtrip_raw() {
        let key = derive_obfs_key("awg-raw-psk");
        let (a, b) = tokio::io::duplex(256 * 1024);
        let awg = AwgParams {
            enabled: true,
            jc: 5,
            jmin: 40,
            jmax: 300,
        };
        let kc = key;
        let cli = tokio::spawn(async move {
            let mut s = ObfsStream::connect(a, &kc, false, awg).await.unwrap();
            s.write_all(b"post-junk-raw-payload").await.unwrap();
            s.flush().await.unwrap();
        });
        let mut srv = ObfsStream::accept(b, &key, false, awg).await.unwrap();
        let mut got = vec![0u8; 21];
        srv.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"post-junk-raw-payload");
        cli.await.unwrap();
    }

    /// Junk over the websocket path: junk records are WS binary frames, discarded
    /// by count, then the payload round-trips through the WS data plane.
    #[tokio::test]
    async fn awg_junk_roundtrip_ws() {
        let key = derive_obfs_key("awg-ws-psk");
        let (a, b) = tokio::io::duplex(256 * 1024);
        let awg = AwgParams {
            enabled: true,
            jc: 7,
            jmin: 40,
            jmax: 300,
        };
        let kc = key;
        let cli = tokio::spawn(async move {
            let mut s = ObfsStream::connect(a, &kc, true, awg).await.unwrap();
            s.write_all(b"post-junk-ws-payload").await.unwrap();
            s.flush().await.unwrap();
        });
        let mut srv = ObfsStream::accept(b, &key, true, awg).await.unwrap();
        let mut got = vec![0u8; 20];
        srv.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"post-junk-ws-payload");
        cli.await.unwrap();
    }

    /// REGRESSION GUARD: `jc=0` + `fronting=none` must be byte-identical to the
    /// pre-F2/F3 wire. We capture the exact wire bytes a sender emits for a fixed
    /// payload with `AwgParams::default()` (disabled) and assert no junk / no WS
    /// framing was added — i.e. the wire is exactly `nonce(12) ++ ChaCha20(payload)`.
    #[tokio::test]
    async fn jc0_no_fronting_wire_unchanged() {
        let key = derive_obfs_key("regress-psk");
        // Client half writes into a duplex whose other end we read raw off the wire.
        let (a, mut wire) = tokio::io::duplex(64 * 1024);
        let kc = key;
        let cli = tokio::spawn(async move {
            // Server side of the nonce exchange: feed a server nonce so connect()
            // completes, then observe what the client put on the wire.
            let mut s = ObfsStream::connect(a, &kc, false, AwgParams::default())
                .await
                .unwrap();
            s.write_all(b"REGRESSION").await.unwrap();
            s.flush().await.unwrap();
        });

        // Read client nonce (12 raw bytes — no junk, no WS frame).
        let mut client_nonce = [0u8; NONCE_LEN];
        wire.read_exact(&mut client_nonce).await.unwrap();
        // Send a fixed server nonce back so the client derives keystreams.
        let server_nonce = [7u8; NONCE_LEN];
        wire.write_all(&server_nonce).await.unwrap();
        wire.flush().await.unwrap();

        // Next 10 wire bytes must be exactly ChaCha20(key, client_nonce) XOR payload
        // with NO framing/junk overhead.
        let mut body = [0u8; 10];
        wire.read_exact(&mut body).await.unwrap();
        let mut expect = b"REGRESSION".to_vec();
        cipher_from(&key, &client_nonce).apply_keystream(&mut expect);
        assert_eq!(&body, expect.as_slice(), "jc=0/no-fronting wire changed");
        cli.await.unwrap();
    }

    /// The junk-length window is enforced: a `jmax` above the 1400 cap is clamped,
    /// and `jc` above 128 is capped, so memory stays bounded regardless of config.
    #[test]
    fn awg_caps_are_enforced() {
        let a = AwgParams {
            enabled: true,
            jc: 10_000,
            jmin: 40,
            jmax: 9_000,
        };
        assert_eq!(a.effective_jc(), AWG_JC_CAP);
        let (jmin, jmax) = a.clamp_window();
        assert_eq!(jmax, AWG_LEN_CAP);
        assert!(jmin <= jmax);
        // Disabled → zero effective junk regardless of jc.
        let d = AwgParams {
            enabled: false,
            jc: 50,
            ..AwgParams::default()
        };
        assert_eq!(d.effective_jc(), 0);
    }
}
