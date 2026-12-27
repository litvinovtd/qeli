use super::*;
use crate::protocol::data_frag;
use sha2::{Digest, Sha256};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use tokio::net::TcpListener;

fn pair() -> (Credentials, Credentials) {
    let a = identity(&generate_identity_key().unwrap()).unwrap();
    let b = identity(&generate_identity_key().unwrap()).unwrap();
    let first = Sha256::digest(a.cert[0].as_ref()).into();
    let second = Sha256::digest(b.cert[0].as_ref()).into();
    let id = rand::random();
    (
        Credentials {
            id,
            local: a,
            peer: second,
            initiator: true,
            cipher: PeerCipher::Auto,
        },
        Credentials {
            id,
            local: b,
            peer: first,
            initiator: false,
            cipher: PeerCipher::Auto,
        },
    )
}

#[test]
fn identity_key_keeps_the_wire_signature_scheme() {
    let compatible = generate_identity_key().unwrap();
    assert_eq!(compatible.algorithm(), &rcgen::PKCS_ECDSA_P256_SHA256);
    assert!(identity(&compatible).is_ok());
    let incompatible = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
    assert!(identity(&incompatible).is_err());
}

async fn tcp_pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (a, b) = tokio::join!(
        TcpStream::connect(listener.local_addr().unwrap()),
        listener.accept()
    );
    (a.unwrap(), b.unwrap().0)
}

#[tokio::test]
async fn native_peer_tcp_mutual_tls_retains_frame_boundaries() {
    let (a, b) = pair();
    let (left, right) = tcp_pair().await;
    let (left, right) = tokio::join!(authenticate_tcp(left, &a), authenticate_tcp(right, &b));
    let (mut send_a, mut recv_a) = left.unwrap();
    let (mut send_b, mut recv_b) = right.unwrap();
    send_a.send(b"small").await.unwrap();
    send_a.send(&vec![9; MAX_BODY]).await.unwrap();
    assert_eq!(recv_b.recv().await.unwrap(), b"small");
    assert_eq!(recv_b.recv().await.unwrap(), vec![9; MAX_BODY]);
    send_b.send(b"response").await.unwrap();
    assert_eq!(recv_a.recv().await.unwrap(), b"response");
    assert!(send_a.send(&[]).await.is_err());
    assert!(send_a.send(&vec![0; MAX_BODY + 1]).await.is_err());
}

#[tokio::test]
async fn native_peer_tcp_checks_both_keys_signatures_and_exchange_id() {
    for mode in 0..4 {
        let (mut a, mut b) = pair();
        match mode {
            0 => a.peer = [0; 32],
            1 => b.peer = [0; 32],
            2 => b.id[0] ^= 0x20,
            _ => {
                // The expected public key with a different signer cannot produce
                // the TLS 1.3 CertificateVerify proof for that public key.
                b.local = Arc::new(rustls::sign::CertifiedKey::new(
                    b.local.cert.clone(),
                    a.local.key.clone(),
                ));
            }
        }
        let (left, right) = tcp_pair().await;
        let (left, right) = tokio::join!(authenticate_tcp(left, &a), authenticate_tcp(right, &b));
        assert!(
            left.is_err() && right.is_err(),
            "unexpected acceptance in case {mode}"
        );
    }
}

async fn udp_socket() -> Arc<UdpSocket> {
    Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap())
}

async fn connect_pair(a: &UdpSocket, b: &UdpSocket) {
    a.connect(b.local_addr().unwrap()).await.unwrap();
    b.connect(a.local_addr().unwrap()).await.unwrap();
}

#[tokio::test]
async fn explicit_cipher_authenticates_direct_tcp_and_udp() {
    use rustls::CipherSuite;

    for (cipher, expected) in [
        (PeerCipher::Aes128Gcm, CipherSuite::TLS13_AES_128_GCM_SHA256),
        (PeerCipher::Aes256Gcm, CipherSuite::TLS13_AES_256_GCM_SHA384),
        (
            PeerCipher::ChaCha20Poly1305,
            CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
        ),
    ] {
        let (mut a, mut b) = pair();
        a.cipher = cipher;
        b.cipher = cipher;
        let (left, right) = tcp_pair().await;
        let (first, second) = tokio::join!(tls::stream(left, &a), tls::stream(right, &b));
        for stream in [first.unwrap(), second.unwrap()] {
            assert_eq!(stream.get_ref().1.alpn_protocol(), None);
            assert_eq!(
                stream
                    .get_ref()
                    .1
                    .negotiated_cipher_suite()
                    .unwrap()
                    .suite(),
                expected
            );
        }
        let (left, right) = (udp_socket().await, udp_socket().await);
        connect_pair(&left, &right).await;
        let (first, second) =
            tokio::join!(udp::authenticate(left, &a), udp::authenticate(right, &b));
        let (mut tx_a, mut rx_a) = first.unwrap();
        let (mut tx_b, mut rx_b) = second.unwrap();
        tx_a.send(b"direct UDP").await.unwrap();
        tx_b.send(b"reverse direction").await.unwrap();
        assert_eq!(rx_b.recv().await.unwrap(), b"direct UDP");
        assert_eq!(rx_a.recv().await.unwrap(), b"reverse direction");
    }
}

#[tokio::test]
async fn explicit_cipher_does_not_downgrade_to_auto_or_other_algorithms() {
    for other in [PeerCipher::Auto, PeerCipher::ChaCha20Poly1305] {
        let (mut a, mut b) = pair();
        a.cipher = PeerCipher::Aes256Gcm;
        b.cipher = other;
        let (left, right) = tcp_pair().await;
        let (first, second) = tokio::join!(authenticate_tcp(left, &a), authenticate_tcp(right, &b));
        assert!(first.is_err() && second.is_err());

        let (left, right) = (udp_socket().await, udp_socket().await);
        connect_pair(&left, &right).await;
        let (first, second) = tokio::join!(authenticate_udp(left, &a), authenticate_udp(right, &b));
        assert!(first.is_err() && second.is_err());
    }
}

#[tokio::test]
async fn native_peer_udp_recovers_lost_flight_and_rejects_replayed_and_corrupt_data() {
    let (a, b) = pair();
    let (left, towards_left, towards_right, right) = (
        udp_socket().await,
        udp_socket().await,
        udp_socket().await,
        udp_socket().await,
    );
    connect_pair(&left, &towards_left).await;
    connect_pair(&right, &towards_right).await;
    let lost = Arc::new(AtomicBool::new(false));
    let modified = Arc::new(AtomicBool::new(false));
    let fragments = Arc::new(AtomicUsize::new(0));
    let relay = {
        let (lost, modified, fragments) = (lost.clone(), modified.clone(), fragments.clone());
        tokio::spawn(async move {
            let mut l = [0; 2048];
            let mut r = [0; 2048];
            loop {
                tokio::select! {
                    left = towards_left.recv(&mut l) => {
                        let n=left.unwrap();
                        assert!(n<=1200);
                        let packet = &l[..n];
                        if data_frag::is_data_fragment(packet) { fragments.fetch_add(1,Ordering::Relaxed); }
                        if packet.first() == Some(&0x17) && !modified.swap(true,Ordering::Relaxed) {
                            let mut corrupt = packet.to_vec();
                            *corrupt.last_mut().unwrap() ^= 0x01;
                            towards_right.send(&corrupt).await.unwrap();
                            towards_right.send(packet).await.unwrap();
                        }
                        towards_right.send(packet).await.unwrap();
                    }
                    right = towards_right.recv(&mut r) => {
                        let n=right.unwrap();
                        assert!(n<=1200);
                        if r[..n].starts_with(b"QPH1") && r.get(16)==Some(&3)
                            && !lost.swap(true,Ordering::Relaxed) {continue;}
                        towards_left.send(&r[..n]).await.unwrap();
                    }
                }
            }
        })
    };
    let responder = tokio::spawn(async move {
        let (mut sender, mut receiver) = authenticate_udp(right, &b).await.unwrap();
        for expected in [b"first".as_slice(), &vec![0xaa; 4096], b"last"] {
            let packet = receiver.recv().await.unwrap();
            assert_eq!(packet, expected);
            sender.send(&packet).await.unwrap();
        }
    });
    tokio::time::timeout(HANDSHAKE_BUDGET + Duration::from_secs(2), async {
        let (mut sender, mut receiver) = authenticate_udp(left, &a).await.unwrap();
        for packet in [b"first".as_slice(), &vec![0xaa; 4096], b"last"] {
            sender.send(packet).await.unwrap();
            assert_eq!(receiver.recv().await.unwrap(), packet);
        }
        responder.await.unwrap();
    })
    .await
    .unwrap();
    relay.abort();
    assert!(lost.load(Ordering::Relaxed) && modified.load(Ordering::Relaxed));
    assert!(fragments.load(Ordering::Relaxed) >= 4);
}

#[tokio::test]
async fn native_peer_udp_recovers_when_initiator_retries_before_responder() {
    retry_udp_with_delayed_flight(false).await;
}

#[tokio::test]
async fn native_peer_udp_ignores_the_order_of_old_and_new_client_hellos() {
    retry_udp_with_delayed_flight(true).await;
}

async fn retry_udp_with_delayed_flight(delay_hello: bool) {
    let (a, b) = pair();
    let (left, towards_left, towards_right, right) = (
        udp_socket().await,
        udp_socket().await,
        udp_socket().await,
        udp_socket().await,
    );
    connect_pair(&left, &towards_left).await;
    connect_pair(&right, &towards_right).await;
    let (first_response, seen) = tokio::sync::oneshot::channel();
    let restored = Arc::new(AtomicBool::new(false));
    let forward = {
        let restored = restored.clone();
        tokio::spawn(async move {
            let mut first_response = Some(first_response);
            let mut delayed = Vec::new();
            let (mut l, mut r) = ([0; 1201], [0; 1201]);
            loop {
                tokio::select! {
                    n = towards_left.recv(&mut l) => {
                        let packet = &l[..n.unwrap()];
                        if delay_hello && !restored.load(Ordering::Acquire) {
                            delayed.push(packet.to_vec());
                            if packet.get(17).zip(packet.get(18)).is_some_and(|(index, count)| index + 1 == *count) {
                                if let Some(notify) = first_response.take() {
                                    let _ = notify.send(());
                                }
                            }
                        } else {
                            towards_right.send(packet).await.unwrap();
                        }
                    }
                    n = towards_right.recv(&mut r) => {
                        let packet = &r[..n.unwrap()];
                        if restored.load(Ordering::Acquire) {
                            if packet.starts_with(b"QPH1") && packet.get(16) == Some(&1) && !delayed.is_empty() {
                                for old in delayed.drain(..) {
                                    towards_right.send(&old).await.unwrap();
                                }
                                tokio::time::sleep(Duration::from_millis(40)).await;
                            }
                            towards_left.send(packet).await.unwrap();
                        } else if packet.starts_with(b"QPH1") && packet.get(16) == Some(&1) {
                            if let Some(notify) = first_response.take() {
                                let _ = notify.send(());
                            }
                        }
                    }
                }
            }
        })
    };
    let responder = tokio::spawn(async move { authenticate_udp(right, &b).await });
    let first = tokio::spawn({
        let left = left.clone();
        let a = a.clone();
        async move { authenticate_udp(left, &a).await }
    });
    // Restart only the initiator. Depending on the case, either the first
    // response is lost or the first ClientHello arrives after the new one.
    tokio::time::timeout(Duration::from_secs(2), seen)
        .await
        .unwrap()
        .unwrap();
    first.abort();
    assert!(matches!(first.await, Err(error) if error.is_cancelled()));
    restored.store(true, Ordering::Release);
    tokio::time::timeout(Duration::from_secs(2), async {
        let ((mut send_a, mut recv_a), (mut send_b, mut recv_b)) = {
            let (left, right) = tokio::join!(authenticate_udp(left, &a), responder);
            (left.unwrap(), right.unwrap().unwrap())
        };
        send_a.send(b"retry").await.unwrap();
        assert_eq!(recv_b.recv().await.unwrap(), b"retry");
        send_b.send(b"ack").await.unwrap();
        assert_eq!(recv_a.recv().await.unwrap(), b"ack");
    })
    .await
    .unwrap();
    forward.abort();
}

#[tokio::test]
async fn native_peer_udp_rejects_unpinned_identity_and_old_epoch_data() {
    let (a, mut b) = pair();
    b.peer[0] ^= 1;
    let (left, right) = (udp_socket().await, udp_socket().await);
    connect_pair(&left, &right).await;
    let (left, right) = tokio::join!(authenticate_udp(left, &a), authenticate_udp(right, &b));
    assert!(left.is_err() && right.is_err());
    // The address remains unchanged across a second fresh mutual handshake. A
    // record previously emitted on that tuple must not decrypt in the new epoch.
    let (a, b) = pair();
    let (sa, sb, forward_a, forward_b) = (
        udp_socket().await,
        udp_socket().await,
        udp_socket().await,
        udp_socket().await,
    );
    connect_pair(&sa, &forward_a).await;
    connect_pair(&sb, &forward_b).await;
    let (captured_tx, mut captured_rx) = tokio::sync::mpsc::channel(2);
    let fwd = forward_b.clone();
    let task = tokio::spawn(async move {
        let (mut l, mut r) = ([0; 1201], [0; 1201]);
        loop {
            tokio::select! {
                n=forward_a.recv(&mut l) => {
                    let n=n.unwrap();
                    if l[0]==0x17 { let _=captured_tx.try_send(l[..n].to_vec()); }
                    fwd.send(&l[..n]).await.unwrap();
                }
                n=fwd.recv(&mut r) => { forward_a.send(&r[..n.unwrap()]).await.unwrap(); }
            }
        }
    });
    let split = || async {
        let (aa, bb) = tokio::join!(
            authenticate_udp(sa.clone(), &a),
            authenticate_udp(sb.clone(), &b)
        );
        (aa.unwrap().0, bb.unwrap().1)
    };
    let (mut tx, mut rx) = split().await;
    tx.send(b"old").await.unwrap();
    assert_eq!(rx.recv().await.unwrap(), b"old");
    let stale = captured_rx.recv().await.unwrap();
    drop((tx, rx));
    let (mut tx, mut rx) = split().await;
    forward_b.send(&stale).await.unwrap();
    tx.send(b"new").await.unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(1), rx.recv())
            .await
            .unwrap()
            .unwrap(),
        b"new"
    );
    task.abort();
}

async fn receive_udp_control(receiver: &mut Receiver, sender: &mut Sender) -> PmtuMessage {
    tokio::time::timeout(Duration::from_secs(3), async {
        tokio::select! {
            message = sender.next_udp_pmtu_message() => message.expect("UDP control"),
            packet = receiver.recv() => panic!("unexpected application packet: {packet:?}"),
        }
    })
    .await
    .expect("UDP control timed out")
}

#[tokio::test]
async fn native_peer_udp_pmtu_keeps_the_reverse_direction_at_base_until_proven() {
    let (a, b) = pair();
    let (left, right) = (udp_socket().await, udp_socket().await);
    connect_pair(&left, &right).await;
    let (first, second) = tokio::join!(
        authenticate_udp(left.clone(), &a),
        authenticate_udp(right.clone(), &b),
    );
    let (mut tx_a, mut rx_a) = first.unwrap();
    let (mut tx_b, mut rx_b) = second.unwrap();
    configure_udp_pmtu(&mut tx_a, &mut rx_a, 1400, 9, true);
    configure_udp_pmtu(&mut tx_b, &mut rx_b, 1400, 9, true);

    for expected in [1200, 1323, 1452] {
        tx_a.probe_udp_pmtu(std::time::Instant::now()).await;
        let message = receive_udp_control(&mut rx_b, &mut tx_b).await;
        assert_eq!(message.size, expected);
        assert!(!message.acknowledgment);
        tx_b.handle_udp_pmtu(message).await.unwrap();
        let ack = receive_udp_control(&mut rx_a, &mut tx_a).await;
        assert!(ack.acknowledgment);
        tx_a.handle_udp_pmtu(ack).await.unwrap();
    }

    let body = vec![0x45; 1400];
    let mut buffer = [0; 1500];
    tx_a.send(&body).await.unwrap();
    let len = right.peek(&mut buffer).await.unwrap();
    assert_eq!(len, 1443);
    assert!(!data_frag::is_data_fragment(&buffer[..len]));
    assert_eq!(rx_b.recv().await.unwrap(), body);

    tx_b.send(&body).await.unwrap();
    let len = left.peek(&mut buffer).await.unwrap();
    assert_eq!(len, 1200);
    assert!(data_frag::is_data_fragment(&buffer[..len]));
    assert_eq!(rx_a.recv().await.unwrap(), body);
}

#[tokio::test]
async fn native_peer_udp_base_carries_inner_1280_when_confirmed() {
    let (a, b) = pair();
    let (left, right) = (udp_socket().await, udp_socket().await);
    connect_pair(&left, &right).await;
    let (first, second) = tokio::join!(
        authenticate_udp(left.clone(), &a),
        authenticate_udp(right.clone(), &b),
    );
    let (mut tx_a, mut rx_a) = first.unwrap();
    let (mut tx_b, mut rx_b) = second.unwrap();
    // An adaptive sender respects the ceiling advertised by a peer using only the baseline.
    configure_udp_pmtu(&mut tx_a, &mut rx_a, 1400, 9, true);
    configure_udp_pmtu(&mut tx_b, &mut rx_b, 1400, 9, false);
    for _ in 0..2 {
        tx_a.probe_udp_pmtu(std::time::Instant::now()).await;
        let probe = receive_udp_control(&mut rx_b, &mut tx_b).await;
        tx_b.handle_udp_pmtu(probe).await.unwrap();
        let ack = receive_udp_control(&mut rx_a, &mut tx_a).await;
        tx_a.handle_udp_pmtu(ack).await.unwrap();
    }
    let body = vec![0x45; 1400];
    tx_a.send(&body).await.unwrap();
    let mut buffer = [0; 1500];
    let len = right.peek(&mut buffer).await.unwrap();
    assert_eq!(len, 1323);
    assert!(data_frag::is_data_fragment(&buffer[..len]));
    assert_eq!(rx_b.recv().await.unwrap(), body);
}

#[tokio::test]
async fn native_peer_udp_pmtu_uses_legacy_budget_when_only_one_peer_opts_in() {
    let (a, b) = pair();
    let (left, right) = (udp_socket().await, udp_socket().await);
    connect_pair(&left, &right).await;
    let (first, second) = tokio::join!(
        authenticate_udp(left.clone(), &a),
        authenticate_udp(right.clone(), &b),
    );
    let (mut tx_a, mut rx_a) = first.unwrap();
    let (_, mut rx_b) = second.unwrap();
    configure_udp_pmtu(&mut tx_a, &mut rx_a, 1400, 9, true);

    tx_a.probe_udp_pmtu(std::time::Instant::now()).await;
    let mut buffer = [0; 1500];
    assert!(right.peek(&mut buffer).await.unwrap() < 1200);
    let body = vec![0x45; 1400];
    tx_a.send(&body).await.unwrap();
    assert_eq!(rx_b.recv().await.unwrap(), body);
    assert!(
        tokio::time::timeout(Duration::from_millis(50), left.peek(&mut buffer))
            .await
            .is_err()
    );
}
