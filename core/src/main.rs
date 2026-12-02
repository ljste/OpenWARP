#[cfg(target_os = "macos")]
mod guard;
mod identity;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
mod network;
#[cfg(windows)]
#[path = "windows/network.rs"]
mod network;
#[cfg(target_os = "macos")]
mod portal;
#[cfg(target_os = "macos")]
mod portal_routes;
mod probe;
#[cfg(any(target_os = "macos", test))]
mod tailnet;
mod transport;
mod wifi;
#[cfg(windows)]
mod windows;

fn main() -> anyhow::Result<()> {
    #[cfg(target_os = "macos")]
    return macos::run();
    #[cfg(windows)]
    return windows::run();
}
