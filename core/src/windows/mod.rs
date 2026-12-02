mod capport;
mod enrollment;
mod guard;
mod portal;
mod tunnel;

use crate::network::Signal;
use anyhow::{Result, bail};
use guard::Policy;
use std::{
    ffi::OsString,
    sync::{Arc, mpsc},
    thread,
    time::Duration,
};
use windows_service::{
    define_windows_service,
    service::{
        ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
        ServiceType,
    },
    service_control_handler::{self, ServiceControlHandlerResult},
    service_dispatcher,
};
use winreg::{
    RegKey,
    enums::{HKEY_LOCAL_MACHINE, KEY_ALL_ACCESS, REG_OPTION_VOLATILE},
};

const SERVICE: &str = "OpenWARP";

fn settings() -> Result<RegKey> {
    Ok(RegKey::predef(HKEY_LOCAL_MACHINE)
        .create_subkey(r"SOFTWARE\OpenWARP")?
        .0)
}

struct Worker {
    stop: Arc<Signal>,
    join: thread::JoinHandle<()>,
}

impl Worker {
    fn start() -> Result<Self> {
        let stop = Arc::new(Signal::new()?);
        let signal = stop.clone();
        settings()?.set_value("Status", &"Connecting")?;
        let join = thread::spawn(move || {
            if let Err(e) = tunnel::run(&signal)
                && let Ok(key) = settings()
            {
                let _ = key.set_value("Status", &format!("Error: {e:#}"));
            }
        });
        Ok(Self { stop, join })
    }

    fn stop(self) {
        self.stop.set();
        let _ = self.join.join();
    }
}

fn supervise(events: mpsc::Receiver<u32>) -> Result<()> {
    let config = settings()?;
    let mut wanted: u32 = config.get_value("Requested").unwrap_or(0);
    let mut kill: u32 = config.get_value("KillSwitch").unwrap_or(0);
    let runtime = config
        .create_subkey_with_options_flags("Session", REG_OPTION_VOLATILE, KEY_ALL_ACCESS)?
        .0;
    if kill == 0 && runtime.get_value::<u32, _>("Requested").unwrap_or(0) == 0 {
        wanted = 0;
        config.set_value("Requested", &wanted)?;
    }
    if wanted == 0 || kill == 0 {
        Policy::durable(None)?;
    }
    let mut worker = if wanted != 0 {
        Some(Worker::start()?)
    } else {
        config.set_value("Status", &"Disconnected")?;
        None
    };
    for command in events {
        match command {
            128 if wanted != 0 && worker.as_ref().is_some_and(|w| !w.join.is_finished()) => {
                continue;
            }
            128 => {
                wanted = 1;
                config.set_value("Requested", &wanted)?;
            }
            129 => {
                wanted = 0;
                config.set_value("Requested", &wanted)?;
            }
            130 | 131 => {
                kill = u32::from(command == 130);
                config.set_value("KillSwitch", &kill)?;
                if wanted != 0 && kill != 0 {
                    // Arm before releasing the active adapter's session filters.
                    if let Some(id) = enrollment::existing()? {
                        Policy::durable(Some(&id))?;
                    }
                }
            }
            132 | 133 => {
                config.set_value("AllowTailscale", &u32::from(command == 132))?;
            }
            0 => {
                if let Some(w) = worker.take() {
                    w.stop();
                }
                break;
            }
            _ => continue,
        }
        runtime.set_value("Requested", &wanted)?;
        if let Some(w) = worker.take() {
            w.stop();
        }
        if wanted == 0 || kill == 0 {
            Policy::durable(None)?;
        }
        if wanted != 0 {
            worker = Some(Worker::start()?);
        } else {
            config.set_value("Status", &"Disconnected")?;
        }
    }
    Ok(())
}

define_windows_service!(service_entry, service_main);

fn service_main(_: Vec<OsString>) {
    let (sender, events) = mpsc::channel();
    let handler = move |control| {
        let command = match control {
            ServiceControl::Interrogate => return ServiceControlHandlerResult::NoError,
            ServiceControl::Stop | ServiceControl::Shutdown => 0,
            ServiceControl::UserEvent(c) => c.to_raw(),
            _ => return ServiceControlHandlerResult::NotImplemented,
        };
        let _ = sender.send(command);
        ServiceControlHandlerResult::NoError
    };
    let Ok(handle) = service_control_handler::register(SERVICE, handler) else {
        return;
    };
    let status = |state, exit| ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted: if state == ServiceState::Running {
            ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
        } else {
            ServiceControlAccept::empty()
        },
        exit_code: ServiceExitCode::Win32(exit),
        checkpoint: 0,
        wait_hint: Duration::ZERO,
        process_id: None,
    };
    if handle
        .set_service_status(status(ServiceState::Running, 0))
        .is_err()
    {
        return;
    }
    let result = supervise(events);
    if let Err(e) = &result
        && let Ok(key) = settings()
    {
        let _ = key.set_value("Status", &format!("Service error: {e:#}"));
    }
    let _ = handle.set_service_status(status(ServiceState::Stopped, u32::from(result.is_err())));
}

pub fn run() -> Result<()> {
    match std::env::args().nth(1).as_deref() {
        Some("service") => Ok(service_dispatcher::start(SERVICE, service_entry)?),
        Some("disarm") => {
            let key = settings()?;
            key.set_value("Requested", &0u32)?;
            key.set_value("KillSwitch", &0u32)?;
            Policy::durable(None)
        }
        Some("uninstall-policy") => Policy::uninstall(),
        Some("portal") => portal::run(),
        _ => bail!("Use the OpenWARP tray to control the installed service"),
    }
}
