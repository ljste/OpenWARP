use super::{
    enrollment,
    guard::{ConnectedPolicy, Policy},
    settings,
};
use crate::{
    identity::Identity,
    network::{Signal, SignalId, ready},
    probe,
    transport::Tunnel,
};
use anyhow::{Context, Result, ensure};
use std::{
    env, io,
    os::windows::process::CommandExt,
    path::PathBuf,
    process::Command,
    sync::{Arc, mpsc},
    thread,
    time::Duration,
};
use wintun_bindings::{Adapter, Session};

fn script(name: &str, args: &[String]) -> Result<()> {
    let root = PathBuf::from(env::var_os("SystemRoot").context("Missing Windows directory")?);
    let script = env::current_exe()?.with_file_name(name);
    let result = Command::new(root.join(r"System32\WindowsPowerShell\v1.0\powershell.exe"))
        .args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
        ])
        .arg(script)
        .args(args)
        .creation_flags(0x08000000)
        .output()?;
    ensure!(
        result.status.success(),
        "{name}: {}",
        String::from_utf8_lossy(&result.stderr).trim()
    );
    Ok(())
}

fn forward(
    tunnel: &mut Tunnel,
    session: &Arc<Session>,
    stop: SignalId,
    verified: &mpsc::Receiver<Result<()>>,
    protection: &mut ConnectedPolicy<'_>,
) -> Result<()> {
    let read = session.get_read_wait_event()?.0 as SignalId;
    let mut frame = [0u8; 1282];
    let mut checking = true;
    let mut pending_packets = true;
    loop {
        tunnel.flush()?;
        let wait = if pending_packets {
            Duration::ZERO
        } else if checking {
            tunnel.timeout().min(Duration::from_millis(150))
        } else {
            tunnel.timeout()
        };
        let events = ready(&[stop, tunnel.fd(), read], protection.refresh(wait)?)?;
        if events[0] {
            return Ok(());
        }
        tunnel.advance(events[1])?;
        tunnel.receive(|ip| match session.send(ip) {
            Ok(_) => Ok(()),
            Err(e) if e.raw_os_error() == Some(111) => Ok(()),
            Err(e) => Err(e.into()),
        })?;
        if events[2] || pending_packets {
            pending_packets = true;
            for _ in 0..256 {
                match session.try_recv(&mut frame[2..]) {
                    Ok(n) => tunnel.send(&frame[..n + 2])?,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        pending_packets = false;
                        break;
                    }
                    Err(e) => return Err(e.into()),
                }
            }
        }
        if checking {
            match verified.try_recv() {
                Ok(result) => {
                    result?;
                    settings()?.set_value("Status", &"Connected")?;
                    checking = false;
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    anyhow::bail!("Interface verification stopped")
                }
                Err(mpsc::TryRecvError::Empty) => (),
            }
        }
    }
}

fn connect(id: &Identity, stop: SignalId, allow_tailscale: bool) -> Result<()> {
    let mut tunnel = Tunnel::dial(id, stop)?;
    probe::verify(&mut tunnel, id, stop)?;
    let dll = env::current_exe()?.with_file_name("wintun.dll");
    let driver = unsafe { wintun_bindings::load_from_path(dll) }?;
    let adapter = Adapter::create(
        &driver,
        "OpenWARP",
        "OpenWARP",
        Some(0x4334021a_5e60_4909_b9ea_734ebaad6161),
    )?;
    let session = Arc::new(adapter.start_session(0x400000)?);
    let index = adapter.get_adapter_index()?.to_string();
    let mut protection =
        ConnectedPolicy::new(unsafe { adapter.get_luid().Value }, id, allow_tailscale)?;
    script(
        "Configure.ps1",
        &[index.clone(), id.ipv4.to_string(), id.ipv6.to_string()],
    )?;
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        let _ = sender.send(script("Verify.ps1", &[index]));
    });
    forward(&mut tunnel, &session, stop, &receiver, &mut protection)
}

pub fn run(stop: &Signal) -> Result<()> {
    let mut delay = Duration::from_secs(1);
    loop {
        if ready(&[stop.id()], Duration::ZERO)?[0] {
            return Ok(());
        }
        let attempt = || -> Result<()> {
            let id = enrollment::load()?;
            id.validate()?;
            let prefs = settings()?;
            if prefs.get_value::<u32, _>("KillSwitch").unwrap_or(0) != 0 {
                Policy::durable(Some(&id))?;
            }
            let allow_tailscale = prefs.get_value::<u32, _>("AllowTailscale").unwrap_or(0) == 1;
            connect(&id, stop.id(), allow_tailscale)
        };
        match attempt() {
            Ok(()) => return Ok(()),
            Err(e) => settings()?.set_value("Status", &format!("Reconnecting: {e:#}"))?,
        }
        if ready(&[stop.id()], delay)?[0] {
            return Ok(());
        }
        delay = (delay * 2).min(Duration::from_secs(15));
    }
}
