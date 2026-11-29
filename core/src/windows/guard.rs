use crate::identity::Identity;
use anyhow::{Result, ensure};
use std::{env, ffi::c_void, os::windows::ffi::OsStrExt, ptr};

unsafe extern "C" {
    fn openwarp_policy(
        mode: i32,
        luid: u64,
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
    fn apply(mode: i32, luid: u64, id: Option<&Identity>) -> Result<Self> {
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
        Self::apply(i32::from(id.is_some()), 0, id)?;
        Ok(())
    }

    pub fn uninstall() -> Result<()> {
        Self::apply(3, 0, None)?;
        Ok(())
    }

    pub fn connected(luid: u64, id: &Identity) -> Result<Self> {
        Self::apply(2, luid, Some(id))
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
