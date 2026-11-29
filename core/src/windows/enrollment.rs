use crate::identity::Identity;
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use boring::{
    ec::{EcGroup, EcKey},
    nid::Nid,
    pkey::PKey,
};
use chrono::{SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{
    io::{self, ErrorKind},
    net::{IpAddr, SocketAddr},
    ptr, slice,
    time::Duration,
};
use ureq::{
    Agent,
    tls::{RootCerts, TlsConfig, TlsProvider},
};
use uuid::Uuid;
use windows_sys::Win32::{
    Foundation::LocalFree,
    Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
    },
};
use winreg::{RegKey, enums::HKEY_CURRENT_USER};

const API: &str = "https://api.cloudflareclient.com/v0a4471/reg";

#[derive(Deserialize, Serialize)]
struct Registration {
    id: String,
    token: String,
}

#[derive(Deserialize, Serialize)]
struct Pending {
    registration: Registration,
    key: String,
}

#[derive(Deserialize)]
struct Addresses {
    v4: String,
    v6: String,
}
#[derive(Deserialize)]
struct Interface {
    addresses: Addresses,
}
#[derive(Deserialize)]
struct Peer {
    endpoint: Addresses,
    public_key: String,
}
#[derive(Deserialize)]
struct Config {
    interface: Interface,
    peers: Vec<Peer>,
}
#[derive(Deserialize)]
struct Enrollment {
    config: Config,
}

fn protect(data: &[u8], encrypt: bool) -> io::Result<Vec<u8>> {
    let input = CRYPT_INTEGER_BLOB {
        cbData: data.len() as u32,
        pbData: data.as_ptr().cast_mut(),
    };
    let mut output = CRYPT_INTEGER_BLOB::default();
    let ok = unsafe {
        if encrypt {
            CryptProtectData(
                &input,
                ptr::null(),
                ptr::null(),
                ptr::null(),
                ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        } else {
            CryptUnprotectData(
                &input,
                ptr::null_mut(),
                ptr::null(),
                ptr::null(),
                ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        }
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let bytes = unsafe { slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec() };
    unsafe {
        LocalFree(output.pbData.cast());
    }
    Ok(bytes)
}

fn edge(value: &str) -> Result<IpAddr> {
    Ok(value
        .parse::<SocketAddr>()
        .map(|s| s.ip())
        .or_else(|_| value.trim_matches(['[', ']']).parse())?)
}

fn register(agent: &Agent) -> Result<Pending> {
    let curve = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;
    let key = PKey::from_ec_key(EcKey::generate(&curve)?)?;
    let mut public = [0u8; 32];
    let mut private = [0u8; 32];
    unsafe {
        boring_sys::X25519_keypair(public.as_mut_ptr(), private.as_mut_ptr());
    }
    let registration: Registration = agent
        .post(API)
        .header("CF-Client-Version", "a-6.35-4471")
        .send_json(json!({
            "key": STANDARD.encode(public), "key_type":"curve25519", "tunnel_type":"wireguard",
            "tos": Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true), "model":"PC",
            "locale":"en_US", "serial_number": &Uuid::new_v4().simple().to_string()[..16],
            "install_id":"", "fcm_token":"", "os_version":""
        }))?
        .body_mut()
        .read_json()?;
    Uuid::parse_str(&registration.id)?;
    ensure!(!registration.token.is_empty(), "Missing enrollment token");
    Ok(Pending {
        registration,
        key: STANDARD.encode(key.private_key_to_der()?),
    })
}

fn store() -> Result<RegKey> {
    Ok(RegKey::predef(HKEY_CURRENT_USER)
        .create_subkey(r"Software\OpenWARP\Enrollment")?
        .0)
}

pub fn existing() -> Result<Option<Identity>> {
    match store()?.get_raw_value("Identity") {
        Ok(data) => Ok(Some(serde_json::from_slice(&protect(&data.bytes, false)?)?)),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

pub fn load() -> Result<Identity> {
    if let Some(identity) = existing()? {
        return Ok(identity);
    }
    let store = store()?;
    let agent: Agent = Agent::config_builder()
        .user_agent("WARP for Android")
        .max_redirects(0)
        .timeout_global(Some(Duration::from_secs(20)))
        .tls_config(
            TlsConfig::builder()
                .provider(TlsProvider::NativeTls)
                .root_certs(RootCerts::PlatformVerifier)
                .build(),
        )
        .build()
        .into();
    let pending = match store.get_raw_value("Pending") {
        Ok(data) => serde_json::from_slice::<Pending>(&protect(&data.bytes, false)?)?,
        Err(e) if e.kind() == ErrorKind::NotFound => {
            let pending = register(&agent).context("Register with Cloudflare")?;
            store.set_raw_value(
                "Pending",
                &winreg::RegValue {
                    bytes: protect(&serde_json::to_vec(&pending)?, true)?.into(),
                    vtype: winreg::enums::REG_BINARY,
                },
            )?;
            pending
        }
        Err(e) => return Err(e.into()),
    };
    let id = Uuid::parse_str(&pending.registration.id)?;
    let key = PKey::private_key_from_der(&STANDARD.decode(&pending.key)?)?;
    let enrolled: Enrollment = agent
        .patch(format!("{API}/{id}"))
        .header("CF-Client-Version", "a-6.35-4471")
        .header(
            "Authorization",
            format!("Bearer {}", pending.registration.token),
        )
        .send_json(
            json!({"key": STANDARD.encode(key.public_key_to_der()?), "key_type":"secp256r1",
                          "tunnel_type":"masque", "name":"OpenWARP"}),
        )?
        .body_mut()
        .read_json()?;
    let peer = enrolled
        .config
        .peers
        .first()
        .context("Missing registered WARP peer")?;
    let data = json!({"Key":pending.key, "Peer": STANDARD.encode(PKey::public_key_from_pem(peer.public_key.as_bytes())?.public_key_to_der()?),
        "IPv4":enrolled.config.interface.addresses.v4, "IPv6":enrolled.config.interface.addresses.v6,
        "Endpoint4":edge(&peer.endpoint.v4)?, "Endpoint6":edge(&peer.endpoint.v6)?});
    let identity: Identity = serde_json::from_value(data.clone())?;
    identity.validate()?;
    store.set_raw_value(
        "Identity",
        &winreg::RegValue {
            bytes: protect(&serde_json::to_vec(&data)?, true)?.into(),
            vtype: winreg::enums::REG_BINARY,
        },
    )?;
    store.delete_value("Pending")?;
    Ok(identity)
}
