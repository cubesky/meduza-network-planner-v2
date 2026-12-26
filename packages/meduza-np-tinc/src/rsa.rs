//! Tinc uses two PEM envelopes for the same RSA public key across provider versions.
use base64::{engine::general_purpose::STANDARD, Engine};
use spki::{
    der::{
        asn1::{AnyRef, BitStringRef},
        Decode, Encode,
    },
    AlgorithmIdentifierRef, ObjectIdentifier, SubjectPublicKeyInfoRef,
};

const RSA_ENCRYPTION: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
const PKCS1: &str = "RSA PUBLIC KEY";
const SPKI: &str = "PUBLIC KEY";

fn block<'a>(host: &'a str, label: &str) -> Option<&'a str> {
    let start = host.find(&format!("-----BEGIN {label}-----"))?;
    let end = format!("-----END {label}-----");
    Some(&host[start..start + host[start..].find(&end)? + end.len()])
}

fn decode(pem: &str) -> Option<Vec<u8>> {
    let encoded: String = pem.lines().filter(|line| !line.starts_with("-----")).collect();
    STANDARD.decode(encoded).ok()
}

fn encode(label: &str, der: &[u8]) -> String {
    let mut pem = format!("-----BEGIN {label}-----\n");
    for line in STANDARD.encode(der).as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(line).expect("base64 is ASCII"));
        pem.push('\n');
    }
    pem.push_str(&format!("-----END {label}-----"));
    pem
}

/// Preserve the PKCS#1 wire format understood by existing plugins and the manager.
pub fn rsa_public(host: &str) -> Option<String> {
    if let Some(key) = block(host, PKCS1) {
        return Some(key.to_owned());
    }
    let der = decode(block(host, SPKI)?)?;
    let spki = SubjectPublicKeyInfoRef::from_der(&der).ok()?;
    if spki.algorithm.oid != RSA_ENCRYPTION {
        return None;
    }
    Some(encode(PKCS1, spki.subject_public_key.as_bytes()?))
}

pub(super) fn subject_public_key_info(pkcs1: &str) -> Option<String> {
    let der = decode(block(pkcs1, PKCS1)?)?;
    let spki = SubjectPublicKeyInfoRef {
        algorithm: AlgorithmIdentifierRef { oid: RSA_ENCRYPTION, parameters: Some(AnyRef::NULL) },
        subject_public_key: BitStringRef::from_bytes(&der).ok()?,
    };
    Some(encode(SPKI, &spki.to_der().ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_blocks_round_trip_and_only_rsa_is_accepted() {
        let pkcs1 = encode(PKCS1, &[0xab; 270]);
        let spki = subject_public_key_info(&pkcs1).unwrap();
        assert!(spki.starts_with("-----BEGIN PUBLIC KEY-----\n"));
        assert_eq!(rsa_public(&format!("Port = 655\n{spki}\n")).unwrap(), pkcs1);
        assert_eq!(rsa_public(&format!("{pkcs1}\n{spki}\n")).unwrap(), pkcs1);
        assert!(rsa_public("Ed25519PublicKey = test").is_none());
        assert!(rsa_public(&encode(SPKI, b"not a DER key")).is_none());
        let other = SubjectPublicKeyInfoRef {
            algorithm: AlgorithmIdentifierRef { oid: ObjectIdentifier::new_unwrap("1.3.101.112"), parameters: None },
            subject_public_key: BitStringRef::from_bytes(&[0; 32]).unwrap(),
        };
        assert!(rsa_public(&encode(SPKI, &other.to_der().unwrap())).is_none());
    }
}
