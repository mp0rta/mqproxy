// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqproxy contributors
//! `--server-pin`: the SHA-256 of a certificate's SubjectPublicKeyInfo DER, as mqvpn computes
//! it (written form: `mq_transport_api::pin`).

use mq_transport_api::pin::PIN_LEN;
use std::path::Path;
use x509_parser::pem::Pem;
use x509_parser::prelude::{FromDer, X509Certificate};

/// The pin of a DER certificate; `None` when it does not parse.
pub fn spki_pin(cert_der: &[u8]) -> Option<[u8; PIN_LEN]> {
    let (_, cert) = X509Certificate::from_der(cert_der).ok()?;
    let digest = ring::digest::digest(&ring::digest::SHA256, cert.public_key().raw);
    digest.as_ref().try_into().ok()
}

/// The pin of the first certificate in a PEM file: the one a server presents.
pub fn pem_file_pin(path: &Path) -> Result<[u8; PIN_LEN], String> {
    let pem = std::fs::read(path).map_err(|e| e.to_string())?;
    for block in Pem::iter_from_buffer(&pem) {
        let block = block.map_err(|e| e.to_string())?;
        if block.label == "CERTIFICATE" {
            return spki_pin(&block.contents).ok_or_else(|| "unparsable certificate".into());
        }
    }
    Err("no CERTIFICATE block".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use mq_transport_api::pin::encode;
    use std::path::PathBuf;

    fn cert(name: &str) -> PathBuf {
        PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/certs")).join(name)
    }

    /// The value of `openssl x509 -pubkey -noout | openssl pkey -pubin -outform der |
    /// openssl dgst -sha256 -binary`, base64url without padding.
    #[test]
    fn pin_of_the_test_certificate() {
        let p = pem_file_pin(&cert("test.crt")).unwrap();
        assert_eq!(encode(&p), "uPeUztcoQH8kGC52CTU-v6_uy3X56wso9IzBYnv6Gw4");
        let other = pem_file_pin(&cert("origin.crt")).unwrap();
        assert_eq!(
            encode(&other),
            "0xcs-2L0ITkscrwWurP502oNC6Ak5-XqW3v1VkZSEOk"
        );
        assert!(
            pem_file_pin(&cert("test.key")).is_err(),
            "no CERTIFICATE block"
        );
        assert!(pem_file_pin(&cert("absent.crt")).is_err());
        assert_eq!(spki_pin(b"not a certificate"), None);
    }
}
