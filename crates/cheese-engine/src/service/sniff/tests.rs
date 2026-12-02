use cheese_rules::Network;
use tokio::{io::AsyncWriteExt, sync::mpsc};

use super::*;

fn decode(hex: &str) -> Vec<u8> {
    hex.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn plan(protocols: Vec<Protocol>) -> Plan {
    Plan {
        protocols,
        timeout: DEFAULT_TIMEOUT,
    }
}

#[tokio::test]
async fn sniffs_a_client_hello_split_across_records_and_keeps_the_wire_bytes() {
    let handshake = decode(concat!(
        "0100003e03030000000000000000000000000000000000000000000000000000",
        "0000000000000000021301010000130000000f000d00000a736e6966662e7465",
        "7374",
    ));
    let mut wire = Vec::new();
    for fragment in [&handshake[..26], &handshake[26..]] {
        wire.extend_from_slice(&[0x16, 3, 3]);
        wire.extend_from_slice(&u16::try_from(fragment.len()).unwrap().to_be_bytes());
        wire.extend_from_slice(fragment);
    }
    let (mut client, stream) = tokio::io::duplex(8);
    let mut sniffer = StreamSniffer {
        stream,
        prefix: Vec::new(),
        ready: None,
    };
    let (sent, found) = tokio::join!(
        client.write_all(&wire),
        sniffer.sniff(plan(Protocol::on(&Network::Tcp).to_vec()))
    );
    sent.unwrap();
    let found = found.unwrap();
    assert_eq!(found.protocol, Protocol::Tls);
    assert_eq!(found.domain.as_deref(), Some("sniff.test"));
    assert_eq!(sniffer.prefix, wire);
}

#[tokio::test]
async fn sniffs_out_of_order_quic_initials_and_keeps_the_datagrams_in_arrival_order() {
    // Both flights deliver CRYPTO offset 30 before offset 0. The v2 flight
    // contains a PING frame, so its fingerprint differs from the v1 flight.
    for (later, earlier, client) in [
        (
            concat!(
                "c70000000108010203040506070800003b818a86f15b8d515ea869727b731b7f",
                "eb915680ca23394b2874878715e4d28c0cfce0d8eb94ff3af0361548a0aa0d65",
                "41d256f19d8352e8806bc95c",
            ),
            concat!(
                "c0000000010801020304050607080000336b1bcef742da058157ec3b0f64ac4c",
                "52dff4d3ae462219af04c3d36bc7c00e583b5ca93d154b7ac26750091c8c4d22",
                "ddfe78c7",
            ),
            "quic-go",
        ),
        (
            concat!(
                "d06b3343cf08010203040506070800003bffd9b71d24b7d37b74880c6d6b54c9",
                "1837947ea728b3f59cda3054730b5b096292857c79c0e9e044e35f65d0a0faba",
                "60c9ed4d3c59377fbdf5f759",
            ),
            concat!(
                "d46b3343cf0801020304050607080000343c9913c0afc5aaf38918f162cba257",
                "153d68b7f547e8599be5e3aed636ff701ad2d9cbd2795452eb4d12cb17f6db7f",
                "e810c1a223",
            ),
            "chromium",
        ),
    ] {
        let later = decode(later);
        let earlier = decode(earlier);
        let (sender, queue) = mpsc::channel(2);
        sender.send(earlier.clone()).await.unwrap();
        let mut sniffer = DatagramSniffer {
            pending: vec![later.clone()],
            queue,
        };
        let found = sniffer.sniff(plan(vec![Protocol::Quic])).await.unwrap();
        assert_eq!(found.protocol, Protocol::Quic);
        assert_eq!(found.domain.as_deref(), Some("sniff.test"));
        assert_eq!(found.client.as_deref(), Some(client));
        assert_eq!(sniffer.pending, [later, earlier]);
    }
}

#[tokio::test]
async fn retries_a_different_sniffer_against_the_captured_prefix() {
    let (mut client, stream) = tokio::io::duplex(64);
    let banner = b"SSH-2.0-OpenSSH_9.9\r\n";
    client.write_all(banner).await.unwrap();
    let mut sniffer = StreamSniffer {
        stream,
        prefix: Vec::new(),
        ready: None,
    };
    assert!(sniffer.sniff(plan(vec![Protocol::Tls])).await.is_none());
    let found = sniffer.sniff(plan(vec![Protocol::Ssh])).await.unwrap();
    assert_eq!(found.client.as_deref(), Some("OpenSSH_9.9"));
    assert_eq!(sniffer.prefix, banner);
}
