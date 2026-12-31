//! OP PKCS#8/SPKI custody. Missing keys default to RSA-2048. A configured
//! P-384 key selects ES384. OpenSSL preserves Go RSA keys outside ring's profile.
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine,
};
use openssl::{
    bn::BigNumContext,
    ec::PointConversionForm,
    hash::MessageDigest,
    nid::Nid,
    pkey::{Id, PKey, Private},
    rsa::Padding,
};
use ring::{rand::SystemRandom, signature::EcdsaKeyPair};
use rsa::pkcs8::{EncodePrivateKey, PrivateKeyInfoRef};
use serde_json::{json, Value};
use setjoin_authz::es256::{EcAlgorithm, VerifyingKey};
use setjoin_contracts::json::parse_json;
use sha2::{Digest, Sha256, Sha384};
use std::{
    fs,
    io::Write,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
};
use zeroize::Zeroizing;

enum RsaSigner {
    Ring(Box<ring::signature::RsaKeyPair>),
    Legacy(PKey<Private>),
}

enum Signer {
    Rsa {
        pair: RsaSigner,
        n: Vec<u8>,
        e: Vec<u8>,
    },
    Es384 {
        pair: Box<EcdsaKeyPair>,
        public: VerifyingKey,
    },
}

pub struct SigningKey {
    signer: Signer,
    kid: String,
}

impl SigningKey {
    pub fn load(private_path: &str, public_path: &str) -> Result<Self, String> {
        let work = || -> Result<Self, Box<dyn std::error::Error>> {
            if private_path.is_empty() || public_path.is_empty() || private_path == public_path {
                return Err("OIDC key paths must be non-empty and distinct".into());
            }
            let (key, der) = match fs::read_to_string(private_path) {
                Ok(contents) => {
                    let der = decode_pem(&Zeroizing::new(contents))?;
                    let key = PKey::private_key_from_pkcs8(&der)?;
                    (key, der)
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    let key = rsa::RsaPrivateKey::new(&mut rand::rng(), 2048)?;
                    let der = Zeroizing::new(key.to_pkcs8_der()?.as_bytes().to_vec());
                    let key = PKey::private_key_from_pkcs8(&der)?;
                    let encoded = Zeroizing::new(key.private_key_to_pem_pkcs8()?);
                    let mut f = fs::OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .mode(0o600)
                        .open(private_path)?;
                    if let Err(e) = f.write_all(&encoded) {
                        drop(f);
                        let _ = fs::remove_file(private_path);
                        return Err(e.into());
                    }
                    (key, der)
                }
                Err(e) => return Err(e.into()),
            };
            let signer = parse_signer(&key, &der, private_path, public_path)?;
            fs::set_permissions(private_path, fs::Permissions::from_mode(0o600))?;
            let spki = key.public_key_to_der()?;
            fs::write(public_path, key.public_key_to_pem()?)?;
            fs::set_permissions(public_path, fs::Permissions::from_mode(0o644))?;
            Ok(Self {
                signer,
                kid: URL_SAFE_NO_PAD.encode(Sha256::digest(&spki)),
            })
        };
        work().map_err(|e| format!("OIDC key init failed: {e}"))
    }

    pub fn algorithm(&self) -> &'static str {
        match &self.signer {
            Signer::Rsa { .. } => "RS256",
            Signer::Es384 { public, .. } => public.algorithm().as_str(),
        }
    }

    // OIDC Core 3.1.3.6 and 3.3.2.11. Only ID-token links follow the signing hash.
    pub(super) fn token_hash(&self, value: &str) -> String {
        match &self.signer {
            Signer::Rsa { .. } => URL_SAFE_NO_PAD.encode(&Sha256::digest(value.as_bytes())[..16]),
            Signer::Es384 { .. } => URL_SAFE_NO_PAD.encode(&Sha384::digest(value.as_bytes())[..24]),
        }
    }

    pub fn jwks(&self) -> String {
        let key = match &self.signer {
            Signer::Rsa { n, e, .. } => crate::issuance::object(&[
                ("use", json!("sig")),
                ("kty", json!("RSA")),
                ("kid", json!(self.kid)),
                ("alg", json!(self.algorithm())),
                ("n", json!(URL_SAFE_NO_PAD.encode(n))),
                ("e", json!(URL_SAFE_NO_PAD.encode(e))),
            ]),
            Signer::Es384 { public, .. } => crate::issuance::object(&[
                ("use", json!("sig")),
                ("kty", json!("EC")),
                ("kid", json!(self.kid)),
                ("alg", json!(self.algorithm())),
                ("crv", json!(public.algorithm().curve())),
                ("x", json!(URL_SAFE_NO_PAD.encode(public.x()))),
                ("y", json!(URL_SAFE_NO_PAD.encode(public.y()))),
            ]),
        };
        format!("{{\"keys\":[{key}]}}\n")
    }

    pub fn sign(&self, claims: &Value) -> Result<String, String> {
        let header = json!({"alg":self.algorithm(),"kid":self.kid,"typ":"JWT"}).to_string();
        let payload = claims.to_string();
        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header),
            URL_SAFE_NO_PAD.encode(payload)
        );
        let sig = match &self.signer {
            Signer::Es384 { pair, .. } => pair
                .sign(&SystemRandom::new(), input.as_bytes())
                .map_err(|_| "ES384 signing failed")?
                .as_ref()
                .to_vec(),
            Signer::Rsa {
                pair: RsaSigner::Ring(pair),
                ..
            } => {
                let mut sig = vec![0; pair.public().modulus_len()];
                pair.sign(
                    &ring::signature::RSA_PKCS1_SHA256,
                    &SystemRandom::new(),
                    input.as_bytes(),
                    &mut sig,
                )
                .map_err(|_| "RS256 signing failed")?;
                sig
            }
            Signer::Rsa {
                pair: RsaSigner::Legacy(key),
                ..
            } => {
                if key.bits() < 1024 {
                    return Err("RS256 signing failed".into());
                }
                let sign = || -> Result<Vec<u8>, openssl::error::ErrorStack> {
                    let mut signer = openssl::sign::Signer::new(MessageDigest::sha256(), key)?;
                    signer.set_rsa_padding(Padding::PKCS1)?;
                    signer.sign_oneshot_to_vec(input.as_bytes())
                };
                sign().map_err(|_| "RS256 signing failed")?
            }
        };
        Ok(format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig)))
    }

    /// Only the configured OP key and algorithm are accepted. The caller checks the
    /// token kind's issuer, lifetime, audience and durable capability binding.
    pub fn verify(&self, token: &str) -> Option<Value> {
        let mut parts = token.split('.');
        let (h, p, s) = (parts.next()?, parts.next()?, parts.next()?);
        if parts.next().is_some() {
            return None;
        }
        let header: Value = parse_json(&URL_SAFE_NO_PAD.decode(h).ok()?).ok()?;
        if header["alg"] != self.algorithm() || header["kid"] != self.kid {
            return None;
        }
        let input = format!("{h}.{p}");
        let signature = URL_SAFE_NO_PAD.decode(s).ok()?;
        match &self.signer {
            Signer::Es384 { public, .. } => {
                if !public.verify(input.as_bytes(), &signature) {
                    return None;
                }
            }
            Signer::Rsa {
                pair: RsaSigner::Ring(_),
                n,
                e,
            } => ring::signature::RsaPublicKeyComponents { n, e }
                .verify(
                    &ring::signature::RSA_PKCS1_2048_8192_SHA256,
                    input.as_bytes(),
                    &signature,
                )
                .ok()?,
            Signer::Rsa {
                pair: RsaSigner::Legacy(key),
                ..
            } => {
                if key.bits() < 1024 {
                    return None;
                }
                let mut verifier =
                    openssl::sign::Verifier::new(MessageDigest::sha256(), key).ok()?;
                verifier.set_rsa_padding(Padding::PKCS1).ok()?;
                if !verifier.verify_oneshot(&signature, input.as_bytes()).ok()? {
                    return None;
                }
            }
        }
        parse_json(&URL_SAFE_NO_PAD.decode(p).ok()?).ok()
    }
}

fn parse_signer(
    key: &PKey<Private>,
    der: &[u8],
    private_path: &str,
    public_path: &str,
) -> Result<Signer, Box<dyn std::error::Error>> {
    match key.id() {
        Id::RSA => {
            let public = key.rsa()?;
            if !public.check_key()? {
                return Err("invalid OIDC RSA private key".into());
            }
            // Owner-approved security fix 2026-11-05 (#523): never sign with a
            // factorable modulus or a tiny exponent; fail closed, never rotate silently.
            let small_e = *public.e() < *openssl::bn::BigNum::from_u32(65537)?;
            if key.bits() < 2048 || small_e {
                return Err(format!("OIDC signing key {private_path} is RSA-{} with public exponent {}: below the 2048-bit / e>=65537 minimum, refusing to sign. Rotate it: stop the auth server, delete {private_path} and {public_path}, restart to generate a fresh 2048-bit key, and have relying parties refetch /keys",key.bits(),public.e().to_dec_str()?).into());
            }
            let pair = match ring::signature::RsaKeyPair::from_pkcs8(der) {
                Ok(pair) => RsaSigner::Ring(Box::new(pair)),
                Err(_) => RsaSigner::Legacy(key.clone()),
            };
            Ok(Signer::Rsa {
                pair,
                n: public.n().to_vec(),
                e: public.e().to_vec(),
            })
        }
        Id::EC => {
            let ec = key.ec_key()?;
            let info = PrivateKeyInfoRef::try_from(der)?;
            if info.algorithm.parameters_oid()?.to_string() != "1.3.132.0.34"
                || ec.group().curve_name() != Some(Nid::SECP384R1)
            {
                return Err("OIDC EC signing key must use P-384".into());
            }
            ec.check_key()?;
            // PKCS#8 may omit the optional point. OpenSSL derives it, and ring
            // checks it against the scalar before accepting the key pair.
            let algorithm = EcAlgorithm::Es384;
            let mut context = BigNumContext::new()?;
            let point = ec.public_key().to_bytes(
                ec.group(),
                PointConversionForm::UNCOMPRESSED,
                &mut context,
            )?;
            let public = VerifyingKey::from_sec1_for(algorithm, &point)
                .ok_or("invalid OIDC P-384 public key")?;
            let scalar = Zeroizing::new(
                ec.private_key()
                    .to_vec_padded(algorithm.coordinate_len() as i32)?,
            );
            let pair = EcdsaKeyPair::from_private_key_and_public_key(
                algorithm.signing_algorithm(),
                &scalar,
                public.sec1(),
                &SystemRandom::new(),
            )
            .map_err(|_| "invalid OIDC P-384 private key")?;
            Ok(Signer::Es384 {
                pair: Box::new(pair),
                public,
            })
        }
        _ => Err("OIDC private key must be RSA or P-384".into()),
    }
}

fn decode_pem(pem: &str) -> Result<Zeroizing<Vec<u8>>, Box<dyn std::error::Error>> {
    let start = pem.find("-----BEGIN ").ok_or("PEM block is missing")?;
    let first = pem[start..].find('\n').ok_or("invalid PEM")? + start;
    let end = pem[first..].find("-----END ").ok_or("invalid PEM")? + first;
    let raw = Zeroizing::new(
        pem[first..end]
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect::<String>(),
    );
    Ok(Zeroizing::new(STANDARD.decode(raw.as_bytes())?))
}
