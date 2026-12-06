//! A software passkey (a discoverable, user-verifying P-256 credential) that
//! answers the hub's WebAuthn options the way a browser and authenticator
//! would, with `none` attestation. Enough CBOR is encoded by hand.

#![allow(dead_code, reason = "each test file uses a subset")]

use data_encoding::BASE64URL_NOPAD;
use p256::ecdsa::{Signature, SigningKey, signature::Signer as _};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

/// Flags: user present, user verified, attested credential data.
const UP: u8 = 0x01;
const UV: u8 = 0x04;
const AT: u8 = 0x40;

pub struct SoftPasskey {
    key: SigningKey,
    pub cred_id: Vec<u8>,
    /// The user handle the hub gave at registration (the owner ID).
    pub user_handle: Vec<u8>,
    counter: u32,
}

fn b64(bytes: &[u8]) -> String {
    BASE64URL_NOPAD.encode(bytes)
}

fn unb64(s: &str) -> Vec<u8> {
    let s = s.trim_end_matches('=');
    BASE64URL_NOPAD
        .decode(s.as_bytes())
        .unwrap_or_else(|_| panic!("not base64url: {s}"))
}

fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).unwrap();
    b
}

// --- minimal CBOR --------------------------------------------------------

fn head(major: u8, len: usize, out: &mut Vec<u8>) {
    let m = major << 5;
    match len {
        0..=23 => out.push(m | u8::try_from(len).unwrap()),
        24..=0xff => {
            out.push(m | 0x18);
            out.push(u8::try_from(len).unwrap());
        }
        _ => {
            out.push(m | 0x19);
            out.extend_from_slice(&u16::try_from(len).unwrap().to_be_bytes());
        }
    }
}

fn int(v: i64, out: &mut Vec<u8>) {
    if v >= 0 {
        head(0, usize::try_from(v).unwrap(), out);
    } else {
        head(1, usize::try_from(-1 - v).unwrap(), out);
    }
}

fn bytes(b: &[u8], out: &mut Vec<u8>) {
    head(2, b.len(), out);
    out.extend_from_slice(b);
}

fn text(s: &str, out: &mut Vec<u8>) {
    head(3, s.len(), out);
    out.extend_from_slice(s.as_bytes());
}

// -------------------------------------------------------------------------

impl SoftPasskey {
    pub fn new() -> Self {
        let key = loop {
            if let Ok(k) = SigningKey::from_slice(&random::<32>()) {
                break k;
            }
        };
        Self {
            key,
            cred_id: random::<16>().to_vec(),
            user_handle: Vec::new(),
            counter: 0,
        }
    }

    fn cose_key(&self) -> Vec<u8> {
        let point = self.key.verifying_key().to_sec1_point(false);
        let mut out = Vec::new();
        head(5, 5, &mut out);
        int(1, &mut out); // kty
        int(2, &mut out); // EC2
        int(3, &mut out); // alg
        int(-7, &mut out); // ES256
        int(-1, &mut out); // crv
        int(1, &mut out); // P-256
        int(-2, &mut out); // x
        bytes(point.x().unwrap(), &mut out);
        int(-3, &mut out); // y
        bytes(point.y().unwrap(), &mut out);
        out
    }

    fn auth_data(&mut self, rp_id: &str, attested: bool) -> Vec<u8> {
        self.counter += 1;
        let mut out = Sha256::digest(rp_id.as_bytes()).to_vec();
        out.push(UP | UV | if attested { AT } else { 0 });
        out.extend_from_slice(&self.counter.to_be_bytes());
        if attested {
            out.extend_from_slice(&[0u8; 16]); // AAGUID
            out.extend_from_slice(&u16::try_from(self.cred_id.len()).unwrap().to_be_bytes());
            out.extend_from_slice(&self.cred_id);
            out.extend_from_slice(&self.cose_key());
        }
        out
    }

    fn client_data(kind: &str, options: &Value, origin: &str) -> Vec<u8> {
        let challenge = options["publicKey"]["challenge"].as_str().unwrap();
        json!({
            "type": kind,
            "challenge": challenge.trim_end_matches('='),
            "origin": origin,
            "crossOrigin": false,
        })
        .to_string()
        .into_bytes()
    }

    /// Answer `navigator.credentials.create()` options.
    pub fn register(&mut self, options: &Value, origin: &str) -> Value {
        let pk = &options["publicKey"];
        let rp_id = pk["rp"]["id"].as_str().unwrap().to_owned();
        self.user_handle = unb64(pk["user"]["id"].as_str().unwrap());
        assert_eq!(
            pk["authenticatorSelection"]["residentKey"], "required",
            "the hub must ask for a discoverable credential"
        );
        let client_data = Self::client_data("webauthn.create", options, origin);
        let auth_data = self.auth_data(&rp_id, true);
        let mut att = Vec::new();
        head(5, 3, &mut att);
        text("fmt", &mut att);
        text("none", &mut att);
        text("attStmt", &mut att);
        head(5, 0, &mut att);
        text("authData", &mut att);
        bytes(&auth_data, &mut att);
        json!({
            "id": b64(&self.cred_id),
            "rawId": b64(&self.cred_id),
            "type": "public-key",
            "response": {
                "clientDataJSON": b64(&client_data),
                "attestationObject": b64(&att),
                "transports": ["internal"],
            },
            "clientExtensionResults": {},
        })
    }

    /// Answer `navigator.credentials.get()` options.
    pub fn assert(&mut self, options: &Value, origin: &str, rp_id: &str) -> Value {
        let client_data = Self::client_data("webauthn.get", options, origin);
        let auth_data = self.auth_data(rp_id, false);
        let mut signed = auth_data.clone();
        signed.extend_from_slice(&Sha256::digest(&client_data));
        let sig: Signature = self.key.sign(&signed);
        json!({
            "id": b64(&self.cred_id),
            "rawId": b64(&self.cred_id),
            "type": "public-key",
            "response": {
                "clientDataJSON": b64(&client_data),
                "authenticatorData": b64(&auth_data),
                "signature": b64(sig.to_der().as_bytes()),
                "userHandle": b64(&self.user_handle),
            },
            "clientExtensionResults": {},
        })
    }
}
