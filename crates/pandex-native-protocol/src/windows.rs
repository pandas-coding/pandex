use std::ffi::c_void;
use std::io;
use std::os::windows::io::{FromRawHandle, OwnedHandle};
use std::ptr::null_mut;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::windows::named_pipe::{ClientOptions, NamedPipeServer, ServerOptions};
use tokio::time::timeout;
use windows_sys::Win32::Foundation::{ERROR_PIPE_BUSY, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, SECURITY_ATTRIBUTES, TOKEN_GROUPS, TOKEN_QUERY, TokenLogonSid,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use crate::MAX_FRAME_BYTES;

pub const IO_TIMEOUT: Duration = Duration::from_secs(3);

struct LocalAllocation(*mut c_void);

impl Drop for LocalAllocation {
    fn drop(&mut self) {
        // SAFETY: This pointer was allocated by a Windows conversion API using LocalAlloc.
        unsafe { LocalFree(self.0) };
    }
}

pub struct Endpoint {
    name: String,
    logon_sid: String,
}

impl Endpoint {
    pub fn current_logon() -> io::Result<Self> {
        let logon_sid = logon_sid()?;
        Ok(Self {
            name: format!(r"\\.\pipe\pandex-app-browser-v1-{logon_sid}"),
            logon_sid,
        })
    }

    pub fn listen(&self) -> io::Result<NamedPipeServer> {
        let sddl: Vec<u16> = format!("D:P(A;;GRGW;;;{})", self.logon_sid)
            .encode_utf16()
            .chain(Some(0))
            .collect();
        let mut descriptor = null_mut();
        // SAFETY: The SDDL is NUL-terminated and descriptor is a writable out pointer.
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                null_mut(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        let descriptor = LocalAllocation(descriptor);
        let mut attributes = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor.0,
            bInheritHandle: 0,
        };
        // SAFETY: Both the attributes and their descriptor live through pipe creation.
        unsafe {
            ServerOptions::new()
                .first_pipe_instance(true)
                .max_instances(1)
                .reject_remote_clients(true)
                .create_with_security_attributes_raw(
                    &self.name,
                    (&mut attributes as *mut SECURITY_ATTRIBUTES).cast(),
                )
        }
    }

    pub async fn exchange(&self, request: &[u8], wait: Duration) -> io::Result<Vec<u8>> {
        timeout(wait, async {
            let mut pipe = loop {
                match ClientOptions::new().open(&self.name) {
                    Err(error) if error.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) => {
                        tokio::time::sleep(Duration::from_millis(25)).await;
                    }
                    result => break result?,
                }
            };
            write(&mut pipe, request).await?;
            read(&mut pipe).await
        })
        .await?
    }
}

pub fn runtime() -> io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
}

pub async fn read(pipe: &mut (impl AsyncRead + Unpin)) -> io::Result<Vec<u8>> {
    let length = pipe.read_u32_le().await? as usize;
    if length > MAX_FRAME_BYTES {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut bytes = vec![0; length];
    pipe.read_exact(&mut bytes).await?;
    Ok(bytes)
}

pub async fn write(pipe: &mut (impl AsyncWrite + Unpin), bytes: &[u8]) -> io::Result<()> {
    if bytes.len() > MAX_FRAME_BYTES {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    pipe.write_u32_le(bytes.len() as u32).await?;
    pipe.write_all(bytes).await
}

fn logon_sid() -> io::Result<String> {
    // SAFETY: The process pseudo-handle is valid and the out pointer is writable.
    let mut token = null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: OpenProcessToken returned an owned handle that must be closed.
    let _owned = unsafe { OwnedHandle::from_raw_handle(token) };
    let mut bytes = 0;
    // SAFETY: A null buffer with zero size queries the required buffer length.
    unsafe { GetTokenInformation(token, TokenLogonSid, null_mut(), 0, &mut bytes) };
    if (bytes as usize) < size_of::<TOKEN_GROUPS>() {
        return Err(io::Error::last_os_error());
    }
    let mut groups = vec![0usize; (bytes as usize).div_ceil(size_of::<usize>())];
    // SAFETY: The buffer is pointer-aligned and at least bytes long.
    if unsafe {
        GetTokenInformation(
            token,
            TokenLogonSid,
            groups.as_mut_ptr().cast(),
            bytes,
            &mut bytes,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: A successful TokenLogonSid call initializes a TOKEN_GROUPS buffer.
    let groups = unsafe { &*groups.as_ptr().cast::<TOKEN_GROUPS>() };
    if groups.GroupCount != 1 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut sid = null_mut();
    // SAFETY: The SID belongs to the live token-information buffer.
    if unsafe { ConvertSidToStringSidW(groups.Groups[0].Sid, &mut sid) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let _sid = LocalAllocation(sid.cast());
    // SAFETY: ConvertSidToStringSidW returned a NUL-terminated UTF-16 string.
    unsafe {
        let len = (0..).position(|i| *sid.add(i) == 0).unwrap();
        String::from_utf16(std::slice::from_raw_parts(sid, len))
            .map_err(|_| io::ErrorKind::InvalidData.into())
    }
}
