use anyhow::{Result, ensure};
use serde::Deserialize;
use std::{ptr, str, sync::mpsc, thread, time::Duration};
use ureq::{
    Agent, Proxy,
    tls::{RootCerts, TlsConfig, TlsProvider},
};
use url::Url;
use uuid::Uuid;
use windows_sys::{
    Win32::NetworkManagement::Dhcp::{
        DHCPAPI_PARAMS, DHCPCAPI_PARAMS_ARRAY, DHCPCAPI_REQUEST_SYNCHRONOUS, DhcpCApiCleanup,
        DhcpCApiInitialize, DhcpRequestParams,
    },
    core::GUID,
};

#[derive(Deserialize)]
struct State {
    captive: bool,
    #[serde(rename = "user-portal-url")]
    login: Option<String>,
}

fn https(value: &str) -> Option<Url> {
    let url = Url::parse(value).ok()?;
    (url.scheme() == "https"
        && url.host().is_some()
        && url.username().is_empty()
        && url.password().is_none())
    .then_some(url)
}

fn option114(adapter: Uuid) -> Option<Url> {
    let mut version = 0;
    if unsafe { DhcpCApiInitialize(&mut version) } != 0 {
        return None;
    }
    let name: Vec<u16> = adapter
        .braced()
        .to_string()
        .encode_utf16()
        .chain(Some(0))
        .collect();
    let mut option = DHCPAPI_PARAMS {
        OptionId: 114,
        ..Default::default()
    };
    let mut data = [0u8; 2048];
    let mut size = data.len() as u32;
    let status = unsafe {
        DhcpRequestParams(
            DHCPCAPI_REQUEST_SYNCHRONOUS,
            ptr::null_mut(),
            name.as_ptr(),
            ptr::null_mut(),
            DHCPCAPI_PARAMS_ARRAY::default(),
            DHCPCAPI_PARAMS_ARRAY {
                nParams: 1,
                Params: &mut option,
            },
            data.as_mut_ptr(),
            &mut size,
            ptr::null(),
        )
    };
    unsafe {
        DhcpCApiCleanup();
    }
    let offset = (option.Data as usize).checked_sub(data.as_ptr() as usize)?;
    let bytes = data.get(offset..offset.checked_add(option.nBytesData as usize)?)?;
    if status == 0 {
        https(str::from_utf8(bytes).ok()?.trim_end_matches('\0'))
    } else {
        None
    }
}

pub fn check(guid: GUID, port: u16, secret: &str) -> Option<String> {
    let id = Uuid::from_fields(guid.data1, guid.data2, guid.data3, &guid.data4);
    let (send, recv) = mpsc::channel();
    thread::spawn(move || {
        let _ = send.send(option114(id));
    });
    let url = recv.recv_timeout(Duration::from_millis(1200)).ok()??;
    state(url, port, secret).ok()
}

fn state(url: Url, port: u16, secret: &str) -> Result<String> {
    let proxy = Proxy::new(&format!("http://openwarp:{secret}@127.0.0.1:{port}"))?;
    let agent: Agent = Agent::config_builder()
        .proxy(Some(proxy))
        .max_redirects(0)
        .timeout_global(Some(Duration::from_secs(4)))
        .tls_config(
            TlsConfig::builder()
                .provider(TlsProvider::NativeTls)
                .root_certs(RootCerts::PlatformVerifier)
                .build(),
        )
        .build()
        .into();
    let mut response = agent
        .get(url.as_str())
        .header("Accept", "application/captive+json")
        .call()?;
    ensure!(
        response.status() == 200,
        "Invalid captive portal API response"
    );
    let state: State = response.body_mut().with_config().limit(16384).read_json()?;
    Ok(if !state.captive {
        "online".into()
    } else if let Some(url) = state.login.as_deref().and_then(https) {
        format!("captive {url}")
    } else {
        "captive".into()
    })
}

#[cfg(test)]
mod tests {
    use super::https;

    #[test]
    fn advertised_api_requires_authenticated_https() {
        assert!(https("https://hotspot.test/api").is_some());
        for url in [
            "file:///C:/secret",
            "http://hotspot.test/api",
            "https://user@hotspot.test/",
        ] {
            assert!(https(url).is_none());
        }
    }
}
