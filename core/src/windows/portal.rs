use crate::wifi::Wifi;
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use boring::rand::rand_bytes;
use std::{
    io::{self, BufRead, BufReader, Read, Write},
    net::{IpAddr, Ipv4Addr, Shutdown, TcpListener, TcpStream},
    sync::Arc,
    thread,
    time::Duration,
};
use url::Url;
use windows_sys::Win32::NetworkManagement::IpHelper::{GetIfEntry2, MIB_IF_ROW2};

const CONNECT_TEST: &str = "www.msftconnecttest.com";

fn probe(wifi: &Wifi) -> Result<bool> {
    let mut remote = wifi.connect(CONNECT_TEST, 80)?;
    remote.set_read_timeout(Some(Duration::from_secs(4)))?;
    write!(
        remote,
        "GET /connecttest.txt HTTP/1.0\r\nHost: {CONNECT_TEST}\r\nConnection: close\r\n\r\n"
    )?;
    let mut data = Vec::new();
    remote.take(16384).read_to_end(&mut data)?;
    captive_response(&data)
}

fn captive_response(data: &[u8]) -> Result<bool> {
    let text = String::from_utf8_lossy(data);
    let (head, body) = text
        .split_once("\r\n\r\n")
        .context("Incomplete Wi-Fi probe")?;
    Ok(!(head
        .lines()
        .next()
        .is_some_and(|s| s.split_whitespace().nth(1) == Some("200"))
        && body.trim() == "Microsoft Connect Test"))
}

fn relay(
    client: TcpStream,
    auth: &str,
    connect: impl FnOnce(&str, u16) -> Result<TcpStream>,
) -> Result<()> {
    client.set_read_timeout(Some(Duration::from_secs(8)))?;
    let mut client = BufReader::new(client);
    let mut head = Vec::new();
    loop {
        let len = (&mut client)
            .take((16384 - head.len()) as u64)
            .read_until(b'\n', &mut head)?;
        ensure!(len > 0 && head.len() < 16384, "Invalid proxy request");
        if head.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut req = httparse::Request::new(&mut headers);
    ensure!(req.parse(&head)?.is_complete(), "Incomplete headers");
    if !req
        .headers
        .iter()
        .any(|h| h.name.eq_ignore_ascii_case("Proxy-Authorization") && h.value == auth.as_bytes())
    {
        client.get_mut().write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"OpenWARP\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")?;
        return Ok(());
    }
    let method = req.method.context("Missing method")?;
    let target = req.path.context("Missing request target")?;
    let is_connect = method == "CONNECT";
    let url = if is_connect {
        Url::parse(&format!("https://{target}"))?
    } else {
        Url::parse(target)?
    };
    ensure!(
        is_connect || url.scheme() == "http",
        "Unsupported sign-in URL"
    );
    let host = url
        .host_str()
        .context("Missing destination")?
        .trim_matches(['[', ']']);
    let mut remote = connect(host, url.port_or_known_default().context("Unknown port")?)?;
    if is_connect {
        client
            .get_mut()
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")?;
        client.get_mut().set_read_timeout(None)?;
        let mut reader = remote.try_clone()?;
        let mut writer = client.get_ref().try_clone()?;
        thread::scope(|scope| {
            scope.spawn(move || {
                let _ = io::copy(&mut reader, &mut writer);
                let _ = writer.shutdown(Shutdown::Both);
            });
            let _ = io::copy(&mut client, &mut remote);
            let _ = remote.shutdown(Shutdown::Both);
        });
    } else {
        ensure!(
            !req.headers
                .iter()
                .any(|h| h.name.eq_ignore_ascii_case("Transfer-Encoding")),
            "Chunked portal uploads are unsupported"
        );
        let path = &url[url::Position::BeforePath..url::Position::AfterQuery];
        write!(remote, "{method} {path} HTTP/1.1\r\n")?;
        let mut length = None;
        for h in req.headers.iter() {
            if h.name.eq_ignore_ascii_case("Content-Length") {
                ensure!(length.is_none(), "Duplicate Content-Length");
                length = Some(std::str::from_utf8(h.value)?.parse::<u64>()?);
            }
            if ![
                "Proxy-Authorization",
                "Proxy-Connection",
                "Connection",
                "Upgrade",
            ]
            .iter()
            .any(|s| h.name.eq_ignore_ascii_case(s))
            {
                write!(remote, "{}: ", h.name)?;
                remote.write_all(h.value)?;
                remote.write_all(b"\r\n")?;
            }
        }
        remote.write_all(b"Connection: close\r\n\r\n")?;
        io::copy(&mut (&mut client).take(length.unwrap_or(0)), &mut remote)?;
        remote.set_read_timeout(Some(Duration::from_secs(30)))?;
        io::copy(&mut remote, client.get_mut())?;
    }
    Ok(())
}

pub fn run() -> Result<()> {
    let mut args = std::env::args().skip(2);
    let mode = args.next().context("Missing mode")?;
    let index = args.next().context("Missing Wi-Fi interface")?.parse()?;
    let mut row = MIB_IF_ROW2 {
        InterfaceIndex: index,
        ..Default::default()
    };
    ensure!(
        unsafe { GetIfEntry2(&mut row) } == 0 && row.Type == 71 && row.OperStatus == 1,
        "Wi-Fi disconnected"
    );
    let servers = args
        .map(|s| s.split('%').next().unwrap_or("").parse::<IpAddr>())
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let wifi = Arc::new(Wifi::from_interface(index, servers)?);
    ensure!(
        matches!(mode.as_str(), "window" | "check"),
        "Unknown portal action"
    );
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let mut bytes = [0; 32];
    rand_bytes(&mut bytes)?;
    let secret: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    let auth = Arc::new(format!(
        "Basic {}",
        STANDARD.encode(format!("openwarp:{secret}"))
    ));
    let port = listener.local_addr()?.port();
    let check_wifi = wifi.clone();
    let server = thread::spawn(move || -> Result<()> {
        for client in listener.incoming() {
            let client = client?;
            if Arc::strong_count(&wifi) > 40 {
                continue;
            }
            let (wifi, auth) = (wifi.clone(), auth.clone());
            thread::spawn(move || {
                let _ = relay(client, &auth, |host, port| wifi.connect(host, port));
            });
        }
        Ok(())
    });
    if mode == "check" {
        let state = match super::capport::check(row.InterfaceGuid, port, &secret) {
            Some(value) => value,
            None if probe(&check_wifi)? => "captive".into(),
            None => "online".into(),
        };
        println!("{state}");
        return Ok(());
    }
    println!("{port} {secret}");
    io::stdout().flush()?;
    thread::spawn(|| {
        let _ = io::stdin().read(&mut [0]);
        std::process::exit(0);
    });
    thread::spawn(|| {
        thread::sleep(Duration::from_secs(600));
        std::process::exit(0);
    });
    server
        .join()
        .map_err(|_| anyhow::anyhow!("Wi-Fi relay stopped"))?
}

#[cfg(test)]
mod tests {
    use super::{captive_response, relay};
    use std::{
        io::{BufRead, BufReader, Read, Write},
        net::{Ipv4Addr, TcpListener, TcpStream},
        thread,
    };

    #[test]
    fn detects_intercepted_success_and_redirect() {
        assert!(!captive_response(b"HTTP/1.1 200 OK\r\n\r\nMicrosoft Connect Test").unwrap());
        assert!(captive_response(b"HTTP/1.1 200 OK\r\n\r\n<form>login</form>").unwrap());
        assert!(captive_response(b"HTTP/1.1 302 Found\r\nLocation: /login\r\n\r\n").unwrap());
        assert!(captive_response(b"incomplete").is_err());
    }

    fn pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        (client, listener.accept().unwrap().0)
    }

    #[test]
    fn unauthorized_proxy_request_never_opens_an_uplink_socket() {
        let (mut browser, client) = pair();
        browser
            .write_all(b"GET http://portal.test/ HTTP/1.1\r\n\r\n")
            .unwrap();
        relay(client, "Basic secret", |_, _| panic!("unexpected uplink")).unwrap();
        let mut response = String::new();
        browser.read_to_string(&mut response).unwrap();
        assert!(response.starts_with("HTTP/1.1 407 "));
    }

    #[test]
    fn portal_receives_form_but_never_proxy_credentials() {
        let (mut browser, client) = pair();
        let (relay_end, portal) = pair();
        thread::scope(|scope| {
            scope.spawn(move || {
                let mut peer = BufReader::new(portal);
                let mut headers = String::new();
                while !headers.ends_with("\r\n\r\n") {
                    assert!(peer.read_line(&mut headers).unwrap() > 0);
                }
                assert!(headers.starts_with("POST /login?user=1 HTTP/1.1\r\n"));
                assert!(!headers.to_ascii_lowercase().contains("proxy-authorization"));
                let mut body = [0; 3];
                peer.read_exact(&mut body).unwrap();
                assert_eq!(&body, b"yes");
                peer.get_mut()
                    .write_all(b"HTTP/1.0 200 OK\r\n\r\nsigned in")
                    .unwrap();
            });
            scope.spawn(move || {
                relay(client, "Basic secret", |host, port| {
                    assert_eq!((host, port), ("portal.test", 80));
                    Ok(relay_end)
                })
                .unwrap();
            });
            browser.write_all(b"POST http://portal.test/login?user=1 HTTP/1.1\r\nProxy-Authorization: Basic secret\r\nContent-Length: 3\r\n\r\nyes").unwrap();
            let mut response = String::new();
            browser.read_to_string(&mut response).unwrap();
            assert!(response.ends_with("signed in"));
        });
    }
}
