// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqproxy contributors
//! `ConnConfig::server_pins`: with pins, the client accepts only a server certificate whose
//! SubjectPublicKeyInfo hashes to one of them; without, any certificate.
mod common;

use common::lockstep::{CERT, Peer, cfg, exchange, server_role};
use common::pair::{Opts, Pair, T0, cli_addr, closed, conn_cfg, new_streams, send, srv_addr};
use mq_transport::pin::pem_file_pin;
use mq_transport_api::{Event, Role, TransportOps};
use std::path::Path;

fn test_cert_pin() -> [u8; 32] {
    pem_file_pin(Path::new(CERT)).expect("pin of the test certificate")
}

#[test]
fn matching_pin_connects() {
    let mut other = test_cert_pin();
    other[0] ^= 1;
    // Any listed pin will do (a key change lists the old and the new one).
    let mut p = Pair::with(Opts {
        server_pins: vec![other, test_cert_pin()],
        ..Opts::default()
    });
    let s = p.open();
    assert_eq!(send(&p.client, p.now, s, b"ping".to_vec(), true), Ok(4));
    p.exchange();
    assert_eq!(new_streams(&p.sev).len(), 1);
}

#[test]
fn other_pin_fails_the_handshake_before_any_stream() {
    let mut wrong = test_cert_pin();
    wrong[31] ^= 0x80;
    let server = Peer::spawn(cfg(server_role()), vec![srv_addr()]);
    let client = Peer::spawn(cfg(Role::Client), vec![cli_addr(0)]);
    let mut cc = conn_cfg(None);
    cc.server_pins = vec![wrong];
    let conn = client
        .call(T0, move |t, now| t.connect(now, &cc))
        .expect("connect");
    let (mut cev, mut sev) = (Vec::new(), Vec::new());
    let mut now = T0;
    // Until the client reports the close; its draining period runs on its timers.
    for _ in 0..100 {
        exchange(now, &client, &server);
        cev.extend(client.drain_events());
        sev.extend(server.drain_events());
        if closed(&cev, conn).is_some() {
            break;
        }
        let next = [client.next_timeout(), server.next_timeout()];
        let Some(t) = next.into_iter().flatten().min() else {
            break;
        };
        now = now.max(t);
        client.drive(now);
        server.drive(now);
    }
    assert!(closed(&cev, conn).is_some(), "{cev:?}");
    assert!(!cev.contains(&Event::ConnEstablished(conn)), "{cev:?}");
    let c = conn;
    let open = client.call(now, move |t, now| t.open_stream(now, c));
    assert!(open.is_err(), "no stream on a refused connection");
    assert!(
        !sev.iter().any(|e| matches!(e, Event::NewStream(..))),
        "{sev:?}"
    );
}
