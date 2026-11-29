use anyhow::{Context, Result, ensure};
use socket2::{Domain, SockAddr, Socket, Type};
use std::{
    io,
    net::{IpAddr, SocketAddr, UdpSocket},
    ops::Deref,
    os::windows::io::{AsRawHandle, AsRawSocket, FromRawHandle, OwnedHandle},
    ptr,
    time::Duration,
};
use windows_sys::Win32::{
    Foundation::{HANDLE, WAIT_FAILED, WAIT_OBJECT_0, WAIT_TIMEOUT},
    NetworkManagement::IpHelper::{GetBestInterfaceEx, GetIfEntry2, MIB_IF_ROW2},
    Networking::WinSock::*,
    System::Threading::{CreateEventW, SetEvent, WaitForMultipleObjects, WaitForSingleObject},
};

pub type SignalId = isize;

pub struct Signal(OwnedHandle);

impl Signal {
    pub fn new() -> Result<Self> {
        let handle = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
        ensure!(
            !handle.is_null(),
            "CreateEvent: {}",
            io::Error::last_os_error()
        );
        Ok(Self(unsafe { OwnedHandle::from_raw_handle(handle) }))
    }

    pub fn id(&self) -> SignalId {
        self.0.as_raw_handle() as SignalId
    }

    pub fn set(&self) {
        unsafe {
            SetEvent(self.0.as_raw_handle());
        }
    }
}

pub fn ready(ids: &[SignalId], wait: Duration) -> Result<[bool; 3]> {
    let mut handles = [ptr::null_mut(); 3];
    let mut indices = [0; 3];
    let mut n = 0;
    for (i, &id) in ids.iter().enumerate().filter(|(_, id)| **id >= 0) {
        handles[n] = id as HANDLE;
        indices[n] = i;
        n += 1;
    }
    let millis = wait
        .as_nanos()
        .div_ceil(1_000_000)
        .min(u128::from(u32::MAX - 1)) as u32;
    let result = unsafe { WaitForMultipleObjects(n as u32, handles.as_ptr(), 0, millis) };
    let mut events = [false; 3];
    if result != WAIT_TIMEOUT {
        ensure!(
            result != WAIT_FAILED && result < n as u32,
            "Wait failed: {}",
            io::Error::last_os_error()
        );
        for i in 0..n {
            events[indices[i]] = i == result as usize
                || unsafe { WaitForSingleObject(handles[i], 0) } == WAIT_OBJECT_0;
        }
    }
    Ok(events)
}

pub fn bind_interface(socket: &Socket, v4: bool, index: u32) -> io::Result<()> {
    let (level, option, value) = if v4 {
        (IPPROTO_IP, IP_UNICAST_IF, index.to_be())
    } else {
        (IPPROTO_IPV6, IPV6_UNICAST_IF, index)
    };
    if unsafe {
        setsockopt(
            socket.as_raw_socket() as _,
            level,
            option,
            (&raw const value).cast(),
            4,
        )
    } != 0
    {
        return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
    }
    Ok(())
}

pub struct TransportSocket {
    socket: UdpSocket,
    event: Signal,
}

impl Deref for TransportSocket {
    type Target = UdpSocket;
    fn deref(&self) -> &Self::Target {
        &self.socket
    }
}

impl TransportSocket {
    pub fn acknowledge(&self) -> Result<()> {
        let mut events = WSANETWORKEVENTS::default();
        ensure!(
            unsafe {
                WSAEnumNetworkEvents(
                    self.socket.as_raw_socket() as _,
                    self.event.id(),
                    &mut events,
                )
            } == 0,
            "Read socket events: {}",
            unsafe { WSAGetLastError() }
        );
        Ok(())
    }
}

pub fn socket_signal(socket: &TransportSocket) -> SignalId {
    socket.event.id()
}

pub fn physical_socket(edge: IpAddr) -> Result<TransportSocket> {
    let remote = SocketAddr::new(edge, 443);
    let address = SockAddr::from(remote);
    let mut index = 0;
    let err = unsafe { GetBestInterfaceEx(address.as_ptr().cast(), &mut index) };
    ensure!(err == 0, "No route to {edge} (Windows error {err})");
    let mut row = MIB_IF_ROW2 {
        InterfaceIndex: index,
        ..Default::default()
    };
    ensure!(
        unsafe { GetIfEntry2(&mut row) } == 0
            && matches!(row.Type, 6 | 71 | 23 | 243 | 244)
            && (row.InterfaceAndOperStatusFlags._bitfield & 1 != 0 || row.Type == 23),
        "Default route is on another virtual adapter. Disconnect the other VPN."
    );
    let sock = Socket::new(Domain::for_address(remote), Type::DGRAM, None)?;
    bind_interface(&sock, edge.is_ipv4(), index)?;
    sock.connect(&address)
        .context("Connect the WARP transport socket")?;
    let event = Signal::new()?;
    ensure!(
        unsafe {
            WSAEventSelect(
                sock.as_raw_socket() as _,
                event.id(),
                (FD_READ | FD_CLOSE) as _,
            )
        } == 0,
        "Set transport event: {}",
        unsafe { WSAGetLastError() }
    );
    Ok(TransportSocket {
        socket: sock.into(),
        event,
    })
}
