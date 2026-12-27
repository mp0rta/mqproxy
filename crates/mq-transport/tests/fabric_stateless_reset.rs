// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqproxy contributors
//! RFC 9000 §10.3: a server's stateless reset tokens cannot be computed from a connection ID
//! seen on the wire, and a server restarted with the same TLS key file still resets the
//! connections of its previous run.
mod common;

use common::lockstep::{Peer, cfg, server_role};
use common::pair::{MS, Pair, cli_addr, send, srv_addr};
use core::ffi::{c_uint, c_void};

#[allow(non_camel_case_types)]
enum EVP_MD {}

// BoringSSL, linked through xquic-sys.
unsafe extern "C" {
    fn EVP_md5() -> *const EVP_MD;
    fn HMAC(
        md: *const EVP_MD,
        key: *const c_void,
        key_len: usize,
        data: *const u8,
        data_len: usize,
        out: *mut u8,
        out_len: *mut c_uint,
    ) -> *mut u8;
}

/// The token xquic issues for `cid` under an empty reset key: HMAC-MD5 with an empty key
/// (`xqc_gen_reset_token`).
fn empty_key_token(cid: &[u8]) -> [u8; 16] {
    let mut out = [0u8; 16];
    let mut len: c_uint = 0;
    // SAFETY: MD5 writes 16 bytes into `out`; a null key with length 0 is an empty key.
    let r = unsafe {
        HMAC(
            EVP_md5(),
            core::ptr::null(),
            0,
            cid.as_ptr(),
            cid.len(),
            out.as_mut_ptr(),
            &mut len,
        )
    };
    assert!(!r.is_null() && len == 16);
    out
}

/// The server's connection ID of a client 1-RTT datagram after the handshake: the 8 bytes
/// after a short header's first byte.
fn server_cid_on_the_wire(p: &mut Pair) -> Vec<u8> {
    p.record = true;
    let s = p.open();
    assert_eq!(send(&p.client, p.now, s, b"x".to_vec(), false), Ok(1));
    p.exchange();
    p.record = false;
    let d = p
        .wire
        .iter()
        .find(|d| d.from == cli_addr(0) && d.data[0] & 0x80 == 0)
        .expect("a client short-header datagram");
    d.data[1..9].to_vec()
}

#[test]
fn reset_forged_from_a_seen_cid_is_ignored() {
    let mut p = Pair::new();
    let cid = server_cid_on_the_wire(&mut p);
    // 0b01 then unpredictable bits, then the token (RFC 9000 §10.3).
    let mut reset = vec![0x5a; 27];
    reset.extend_from_slice(&empty_key_token(&cid));
    p.client.deliver(p.now, cli_addr(0), srv_addr(), reset);
    p.client.drive(p.now);
    p.exchange();
    assert!(!p.pump_until(10 * MS, 200, |p| p.client_closed().is_some()));
    // Still usable.
    let s = p.open();
    assert_eq!(send(&p.client, p.now, s, b"y".to_vec(), true), Ok(1));
    p.exchange();
    assert!(p.client_closed().is_none() && p.server_closed().is_none());
}

#[test]
fn restarted_server_resets_with_the_same_key_file() {
    let mut p = Pair::new();
    p.server = Peer::spawn(cfg(server_role()), vec![srv_addr()]);
    let s = p.open();
    assert_eq!(send(&p.client, p.now, s, b"z".to_vec(), false), Ok(1));
    p.exchange();
    // At once (well inside the idle timeout): the client recognised the new server's reset.
    assert!(p.pump_until(10 * MS, 200, |p| p.client_closed().is_some()));
}
