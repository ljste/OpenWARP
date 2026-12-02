use crate::identity::Identity;
use anyhow::{Result, ensure};
use std::{
    env,
    ffi::c_void,
    os::windows::ffi::OsStrExt,
    ptr,
    time::{Duration, Instant},
};
use windows_sys::Win32::NetworkManagement::{
    IpHelper::{ConvertInterfaceAliasToLuid, GetIfEntry2, MIB_IF_ROW2},
    Ndis::NET_LUID_LH,
};

const ADAPTER_REFRESH_INTERVAL: Duration = Duration::from_secs(2);

unsafe extern "C" {
    fn openwarp_policy(
        mode: i32,
        luid: u64,
        tailscale_luid: u64,
        endpoint4: u32,
        endpoint6: *const u8,
        helper: *const u16,
        portal: *const u16,
        engine: *mut *mut c_void,
    ) -> u32;
}
#[link(name = "fwpuclnt")]
unsafe extern "system" {
    fn FwpmEngineClose0(engine: *mut c_void) -> u32;
}

pub struct Policy(*mut c_void);

impl Policy {
    fn apply(mode: i32, luid: u64, tailscale_luid: u64, id: Option<&Identity>) -> Result<Self> {
        let path = env::current_exe()?;
        let portal = path.with_file_name("OpenWARP-Portal.exe");
        let wide = |p: &std::path::Path| {
            p.as_os_str()
                .encode_wide()
                .chain(Some(0))
                .collect::<Vec<_>>()
        };
        let mut engine = ptr::null_mut();
        let v4 = id.map_or(0, |x| u32::from(x.endpoint4));
        let v6 = id.map_or([0; 16], |x| x.endpoint6.octets());
        let err = unsafe {
            openwarp_policy(
                mode,
                luid,
                tailscale_luid,
                v4,
                v6.as_ptr(),
                wide(&path).as_ptr(),
                wide(&portal).as_ptr(),
                &mut engine,
            )
        };
        ensure!(err == 0, "Windows Filtering Platform returned {err:#010x}");
        Ok(Self(engine))
    }

    pub fn durable(id: Option<&Identity>) -> Result<()> {
        Self::apply(i32::from(id.is_some()), 0, 0, id)?;
        Ok(())
    }

    pub fn uninstall() -> Result<()> {
        Self::apply(3, 0, 0, None)?;
        Ok(())
    }
}

impl Drop for Policy {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                FwpmEngineClose0(self.0);
            }
        }
    }
}

fn tailscale_adapter() -> u64 {
    let alias: Vec<_> = "Tailscale".encode_utf16().chain(Some(0)).collect();
    let mut luid = NET_LUID_LH::default();
    if unsafe { ConvertInterfaceAliasToLuid(alias.as_ptr(), &mut luid) } != 0 {
        return 0;
    }
    let mut row = MIB_IF_ROW2 {
        InterfaceLuid: luid,
        ..Default::default()
    };
    if unsafe { GetIfEntry2(&mut row) } != 0 {
        return 0;
    }
    let description = row
        .Description
        .split(|unit| *unit == 0)
        .next()
        .unwrap_or(&[]);
    if !description
        .iter()
        .copied()
        .eq("Tailscale Tunnel".encode_utf16())
    {
        return 0;
    }
    unsafe { luid.Value }
}

pub struct ConnectedPolicy<'a> {
    policy: Policy,
    warp_luid: u64,
    tailscale_luid: u64,
    id: &'a Identity,
    next_refresh: Option<Instant>,
}

impl<'a> ConnectedPolicy<'a> {
    pub fn new(warp_luid: u64, id: &'a Identity, allow_tailscale: bool) -> Result<Self> {
        let tailscale_luid = if allow_tailscale {
            tailscale_adapter()
        } else {
            0
        };
        Ok(Self {
            policy: Policy::apply(2, warp_luid, tailscale_luid, Some(id))?,
            warp_luid,
            tailscale_luid,
            id,
            next_refresh: allow_tailscale.then(|| Instant::now() + ADAPTER_REFRESH_INTERVAL),
        })
    }

    pub fn refresh(&mut self, wait: Duration) -> Result<Duration> {
        let Some(mut next) = self.next_refresh else {
            return Ok(wait);
        };
        let now = Instant::now();
        if now >= next {
            let luid = tailscale_adapter();
            if luid != self.tailscale_luid {
                self.policy = Policy::apply(2, self.warp_luid, luid, Some(self.id))?;
                self.tailscale_luid = luid;
            }
            next = now + ADAPTER_REFRESH_INTERVAL;
            self.next_refresh = Some(next);
        }
        Ok(wait.min(next.saturating_duration_since(now)))
    }
}
