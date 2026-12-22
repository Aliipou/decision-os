//! Windows: restricted Low-integrity token, process start with exactly three
//! inherited handles, and mandatory labels. The only module with `unsafe`; every
//! block says why it is sound.
#![allow(unsafe_code)]

use std::ffi::OsStr;
use std::fs::File;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsHandle, AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{
    CloseHandle, HANDLE, HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE, LocalFree,
    SetHandleInformation, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SE_FILE_OBJECT, SetNamedSecurityInfoW,
};
use windows_sys::Win32::Security::{
    ACL, CreateRestrictedToken, CreateWellKnownSid, DISABLE_MAX_PRIVILEGE,
    GetSecurityDescriptorSacl, LABEL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
    SECURITY_ATTRIBUTES, SID_AND_ATTRIBUTES, SetTokenInformation, TOKEN_ADJUST_DEFAULT,
    TOKEN_ASSIGN_PRIMARY, TOKEN_DUPLICATE, TOKEN_MANDATORY_LABEL, TOKEN_QUERY, TokenIntegrityLevel,
    WELL_KNOWN_SID_TYPE, WinBuiltinAdministratorsSid, WinLowLabelSid,
};
use windows_sys::Win32::System::Pipes::CreatePipe;
use windows_sys::Win32::System::Threading::{
    CreateProcessAsUserW, DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT,
    GetCurrentProcess, GetExitCodeProcess, InitializeProcThreadAttributeList, OpenProcessToken,
    PROC_THREAD_ATTRIBUTE_HANDLE_LIST, PROCESS_INFORMATION, STARTF_USESTDHANDLES, STARTUPINFOEXW,
    TerminateProcess, UpdateProcThreadAttribute, WaitForSingleObject,
};

/// `SE_GROUP_INTEGRITY` (winnt.h).
const SE_GROUP_INTEGRITY: u32 = 0x20;
/// SECURITY_MAX_SID_SIZE (68 bytes) as u32 words, so the SID buffer is 4-byte aligned.
const SID_WORDS: usize = 17;

fn check(ok: i32) -> io::Result<()> {
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn own(h: HANDLE) -> io::Result<OwnedHandle> {
    if h.is_null() || h == INVALID_HANDLE_VALUE {
        return Err(io::Error::other("invalid handle"));
    }
    // SAFETY: `h` was just returned to us by a successful Win32 call and nothing
    // else owns it; OwnedHandle closes it exactly once.
    Ok(unsafe { OwnedHandle::from_raw_handle(h) })
}

fn wide(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

fn well_known(kind: WELL_KNOWN_SID_TYPE) -> io::Result<Vec<u32>> {
    let mut buf = vec![0u32; SID_WORDS];
    let mut n = (SID_WORDS * 4) as u32;
    // SAFETY: `buf` is writable for `n` bytes and 4-byte aligned; no domain SID is needed
    // for these well-known SIDs.
    check(unsafe { CreateWellKnownSid(kind, null_mut(), buf.as_mut_ptr().cast(), &mut n) })?;
    Ok(buf)
}

/// The caller's token, restricted: Administrators deny-only, privileges removed,
/// integrity Low.
fn low_token() -> io::Result<OwnedHandle> {
    let mut tok: HANDLE = null_mut();
    // SAFETY: GetCurrentProcess returns a pseudo-handle that needs no closing; `tok` is
    // an out-parameter.
    check(unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_QUERY | TOKEN_ADJUST_DEFAULT,
            &mut tok,
        )
    })?;
    let tok = own(tok)?;
    let mut admins = well_known(WinBuiltinAdministratorsSid)?;
    let disable = [SID_AND_ATTRIBUTES {
        Sid: admins.as_mut_ptr().cast(),
        Attributes: 0,
    }];
    let mut new: HANDLE = null_mut();
    // SAFETY: `disable` holds 1 valid SID that outlives the call; no privilege or
    // restricting-SID arrays are passed (counts 0, null pointers).
    check(unsafe {
        CreateRestrictedToken(
            tok.as_raw_handle(),
            DISABLE_MAX_PRIVILEGE,
            1,
            disable.as_ptr(),
            0,
            null(),
            0,
            null(),
            &mut new,
        )
    })?;
    let new = own(new)?;
    let mut low = well_known(WinLowLabelSid)?;
    let label = TOKEN_MANDATORY_LABEL {
        Label: SID_AND_ATTRIBUTES {
            Sid: low.as_mut_ptr().cast(),
            Attributes: SE_GROUP_INTEGRITY,
        },
    };
    let len = (size_of::<TOKEN_MANDATORY_LABEL>() + SID_WORDS * 4) as u32;
    // SAFETY: `label` is a valid TOKEN_MANDATORY_LABEL whose SID buffer (`low`) outlives
    // the call; lowering the integrity of our own new token needs TOKEN_ADJUST_DEFAULT,
    // which the handle has.
    check(unsafe {
        SetTokenInformation(
            new.as_raw_handle(),
            TokenIntegrityLevel,
            (&raw const label).cast(),
            len,
        )
    })?;
    Ok(new)
}

/// An anonymous pipe; both ends start inheritable.
fn pipe() -> io::Result<(OwnedHandle, OwnedHandle)> {
    let sa = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: null_mut(),
        bInheritHandle: 1,
    };
    let (mut r, mut w): (HANDLE, HANDLE) = (null_mut(), null_mut());
    // SAFETY: out-parameters and a valid SECURITY_ATTRIBUTES.
    check(unsafe { CreatePipe(&mut r, &mut w, &sa, 0) })?;
    Ok((own(r)?, own(w)?))
}

fn set_inherit(h: &OwnedHandle, on: bool) -> io::Result<()> {
    let flag = if on { HANDLE_FLAG_INHERIT } else { 0 };
    // SAFETY: `h` is a live handle we own.
    check(unsafe { SetHandleInformation(h.as_raw_handle(), HANDLE_FLAG_INHERIT, flag) })
}

/// MSVCRT command-line quoting.
fn quote(arg: &str, out: &mut String) {
    if !arg.is_empty() && !arg.contains([' ', '\t', '\n', '\x0b', '"']) {
        out.push_str(arg);
        return;
    }
    out.push('"');
    let mut bs = 0usize;
    for c in arg.chars() {
        match c {
            '\\' => bs += 1,
            '"' => {
                out.extend(std::iter::repeat_n('\\', bs * 2 + 1));
                out.push('"');
                bs = 0;
            }
            _ => {
                out.extend(std::iter::repeat_n('\\', bs));
                out.push(c);
                bs = 0;
            }
        }
    }
    out.extend(std::iter::repeat_n('\\', bs * 2));
    out.push('"');
}

pub(crate) struct Proc(OwnedHandle);

/// Starts `prog args` under the Low token. Returns the process and the parent ends of
/// stdin (write) and stdout (read). Only the child's three stdio handles are inherited.
pub(crate) fn spawn_low(prog: &str, args: &[String]) -> io::Result<(Proc, File, File)> {
    if prog.contains('\0') || args.iter().any(|a| a.contains('\0')) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "NUL in argv"));
    }
    let mut line = String::new();
    quote(prog, &mut line);
    for a in args {
        line.push(' ');
        quote(a, &mut line);
    }
    let mut cmd = wide(OsStr::new(&line));
    let token = low_token()?;

    let (in_r, in_w) = pipe()?;
    let (out_r, out_w) = pipe()?;
    set_inherit(&in_w, false)?;
    set_inherit(&out_r, false)?;
    let err = io::stderr().as_handle().try_clone_to_owned().ok();
    if let Some(e) = &err {
        set_inherit(e, true)?;
    }
    let mut handles: Vec<HANDLE> = vec![in_r.as_raw_handle(), out_w.as_raw_handle()];
    if let Some(e) = &err {
        handles.push(e.as_raw_handle());
    }

    let mut size = 0usize;
    // SAFETY: the documented size query: a null list, which fails and sets `size`.
    unsafe { InitializeProcThreadAttributeList(null_mut(), 1, 0, &mut size) };
    let mut buf = vec![0u64; size.div_ceil(8).max(1)];
    let list = buf.as_mut_ptr().cast();
    // SAFETY: `buf` is at least `size` bytes, 8-byte aligned, and lives until the
    // DeleteProcThreadAttributeList below.
    check(unsafe { InitializeProcThreadAttributeList(list, 1, 0, &mut size) })?;
    let started = (|| {
        // SAFETY: `handles` holds live inheritable handles and outlives CreateProcess.
        check(unsafe {
            UpdateProcThreadAttribute(
                list,
                0,
                PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
                handles.as_ptr().cast(),
                handles.len() * size_of::<HANDLE>(),
                null_mut(),
                null(),
            )
        })?;
        let mut si = STARTUPINFOEXW::default();
        si.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
        si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        si.StartupInfo.hStdInput = in_r.as_raw_handle();
        si.StartupInfo.hStdOutput = out_w.as_raw_handle();
        si.StartupInfo.hStdError = err.as_ref().map_or(null_mut(), |e| e.as_raw_handle());
        si.lpAttributeList = list;
        let mut pi = PROCESS_INFORMATION::default();
        // SAFETY: `cmd` is a mutable NUL-terminated UTF-16 buffer; `si` is a valid
        // STARTUPINFOEXW (EXTENDED_STARTUPINFO_PRESENT) whose handles and attribute list
        // are live; `token` is a primary token restricted from our own.
        check(unsafe {
            CreateProcessAsUserW(
                token.as_raw_handle(),
                null(),
                cmd.as_mut_ptr(),
                null(),
                null(),
                1,
                EXTENDED_STARTUPINFO_PRESENT,
                null(),
                null(),
                &si.StartupInfo,
                &mut pi,
            )
        })?;
        // SAFETY: the thread handle is ours and not needed.
        unsafe { CloseHandle(pi.hThread) };
        own(pi.hProcess)
    })();
    // SAFETY: `list` was initialised above and is deleted once.
    unsafe { DeleteProcThreadAttributeList(list) };
    let proc = started?;
    // The child's ends close here; the parent keeps in_w and out_r.
    drop((in_r, out_w, err));
    Ok((Proc(proc), File::from(in_w), File::from(out_r)))
}

impl Proc {
    /// Waits up to `ms` (u32::MAX = forever); the exit code if it exited.
    pub(crate) fn wait(&mut self, ms: u32) -> io::Result<Option<i32>> {
        // SAFETY: a live process handle we own.
        match unsafe { WaitForSingleObject(self.0.as_raw_handle(), ms) } {
            WAIT_OBJECT_0 => {
                let mut code = 1u32;
                // SAFETY: as above; `code` is an out-parameter.
                check(unsafe { GetExitCodeProcess(self.0.as_raw_handle(), &mut code) })?;
                Ok(Some(code as i32))
            }
            WAIT_TIMEOUT => Ok(None),
            _ => Err(io::Error::last_os_error()),
        }
    }

    pub(crate) fn kill(&mut self) -> io::Result<()> {
        if self.wait(0)?.is_some() {
            return Ok(());
        }
        // SAFETY: a live process handle with PROCESS_TERMINATE (CreateProcess grants all).
        check(unsafe { TerminateProcess(self.0.as_raw_handle(), 1) })
    }
}

pub(crate) enum Label {
    /// Explicit Medium label, no write up: Low processes cannot write.
    MediumNoWriteUp,
    /// Low label: Low processes may write.
    Low,
}

/// Sets the mandatory label of `p` (inherited by everything below a directory).
pub(crate) fn label(p: &Path, l: Label) -> io::Result<()> {
    let level = match l {
        Label::MediumNoWriteUp => "ME",
        Label::Low => "LW",
    };
    let inherit = if p.is_dir() { "OICI" } else { "" };
    let sddl = wide(OsStr::new(&format!("S:(ML;{inherit};NW;;;{level})")));
    let mut sd: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: `sddl` is NUL-terminated; `sd` receives a LocalAlloc'd descriptor freed below.
    check(unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), 1, &mut sd, null_mut())
    })?;
    let res = (|| {
        let (mut present, mut defaulted) = (0i32, 0i32);
        let mut sacl: *mut ACL = null_mut();
        // SAFETY: `sd` is a valid descriptor; out-parameters.
        check(unsafe { GetSecurityDescriptorSacl(sd, &mut present, &mut sacl, &mut defaulted) })?;
        let path = wide(p.as_os_str());
        // SAFETY: `path` is NUL-terminated; `sacl` points into `sd`, alive until LocalFree.
        let rc = unsafe {
            SetNamedSecurityInfoW(
                path.as_ptr(),
                SE_FILE_OBJECT,
                LABEL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                null(),
                sacl,
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::from_raw_os_error(rc as i32))
        }
    })();
    // SAFETY: `sd` came from LocalAlloc in the conversion call and is freed once.
    unsafe { LocalFree(sd) };
    res.map_err(|e| io::Error::new(e.kind(), format!("label {}: {e}", p.display())))
}
