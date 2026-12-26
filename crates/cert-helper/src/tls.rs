use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use rcgen::{CertificateParams, DistinguishedName, KeyPair};
use rustls::{
    RootCertStore,
    client::{WebPkiServerVerifier, danger::ServerCertVerifier},
    pki_types::{CertificateDer, ServerName, UnixTime, pem::PemObject},
};
use ssh_tg_common::{cert::Site, sha256};
use x509_parser::prelude::*;

pub fn csr(names: &[String], key: &KeyPair) -> Result<String> {
    let mut p = CertificateParams::new(names.to_vec())?;
    p.distinguished_name = DistinguishedName::new();
    Ok(STANDARD.encode(p.serialize_request(key)?.der()))
}
// Keep the existing musl-compatible provider used by reqwest and rcgen.
#[allow(deprecated)]
pub fn provider() -> std::sync::Arc<rustls::crypto::CryptoProvider> {
    rustls::crypto::ring::default_provider().into()
}
pub fn roots() -> RootCertStore {
    RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned())
}
pub fn metadata(id: &str, raw: &[u8]) -> Result<Site> {
    let cert = CertificateDer::from_pem_slice(raw)?;
    let (rest, x) = X509Certificate::from_der(&cert).map_err(|_| anyhow::anyhow!("leaf"))?;
    ensure!(rest.is_empty() && !x.is_ca(), "not a leaf");
    let mut names = vec![];
    for san in &x
        .subject_alternative_name()?
        .context("no SAN")?
        .value
        .general_names
    {
        let GeneralName::DNSName(name) = san else {
            anyhow::bail!("only DNS SANs")
        };
        ensure!(
            name.is_ascii()
                && name.len() <= 253
                && name
                    .strip_prefix("*.")
                    .unwrap_or(name)
                    .split('.')
                    .all(|s| !s.is_empty()
                        && s.len() <= 63
                        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')),
            "bad SAN"
        );
        names.push(name.to_ascii_lowercase())
    }
    names.sort();
    ensure!(
        (1..=25).contains(&names.len()) && names.windows(2).all(|p| p[0] != p[1]),
        "invalid SAN set"
    );
    Ok(Site {
        id: id.into(),
        names,
        expires: x.validity.not_after.timestamp(),
        fingerprint: sha256(&cert),
        first_issue: false,
        local_issue: None,
    })
}
// Only re-encode DER certificates. Never copy arbitrary controller text to disk.
pub fn verify(
    raw: &str,
    old: &Site,
    key: &KeyPair,
    sni: &str,
    trust: RootCertStore,
) -> Result<(Site, Vec<u8>)> {
    ensure!(raw.len() <= 65536, "chain size");
    let blocks = CertificateDer::pem_slice_iter(raw.as_bytes()).collect::<Result<Vec<_>, _>>()?;
    ensure!((1..=8).contains(&blocks.len()), "chain length");
    let leaf = &blocks[0];
    let new = metadata(&old.id, raw.as_bytes())?;
    ensure!(
        new.names == old.names && new.fingerprint != old.fingerprint && new.expires > old.expires,
        "policy"
    );
    let (_, x) = X509Certificate::from_der(leaf).map_err(|_| anyhow::anyhow!("leaf"))?;
    ensure!(
        x.public_key().raw == key.public_key_der(),
        "wrong public key"
    );
    WebPkiServerVerifier::builder_with_provider(trust.into(), provider())
        .build()?
        .verify_server_cert(
            leaf,
            &blocks[1..],
            &ServerName::try_from(sni)?,
            &[],
            UnixTime::now(),
        )?;
    let mut pem = String::new();
    for b in blocks {
        pem.push_str("-----BEGIN CERTIFICATE-----\n");
        for chunk in STANDARD.encode(&b).as_bytes().chunks(64) {
            pem.push_str(std::str::from_utf8(chunk)?);
            pem.push('\n')
        }
        pem.push_str("-----END CERTIFICATE-----\n")
    }
    Ok((new, pem.into_bytes()))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn local_key_and_trust_are_both_required() -> Result<()> {
        let names = vec!["www.example.test".into()];
        let key = KeyPair::generate()?;
        assert!(!csr(&names, &key)?.is_empty());
        let mut cp = CertificateParams::new(vec![])?;
        cp.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let sk = KeyPair::generate()?;
        let ca = cp.self_signed(&sk)?;
        let cert = CertificateParams::new(names.clone())?.signed_by(&key, &ca, &sk)?;
        let old = Site {
            id: "a".into(),
            names,
            expires: 0,
            fingerprint: String::new(),
            first_issue: true,
            local_issue: None,
        };
        let raw = cert.pem();
        let mut trust = RootCertStore::empty();
        trust.add(ca.der().clone())?;
        let sni = "www.example.test";
        assert!(verify(&raw, &old, &key, sni, roots()).is_err());
        assert!(verify(&raw, &old, &sk, sni, trust.clone()).is_err());
        let (new, _) = verify(&raw, &old, &key, sni, trust.clone())?;
        assert!(verify(&raw, &new, &key, sni, trust.clone()).is_err());
        let mut bad = old;
        bad.names.push("other.example.test".into());
        assert!(verify(&raw, &bad, &key, sni, trust).is_err());
        Ok(())
    }
}
