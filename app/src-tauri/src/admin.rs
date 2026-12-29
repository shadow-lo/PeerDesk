//! Full access: remote input that also reaches windows running as
//! administrator (Task Manager, Registry Editor ...).
//!
//! Windows drops, without an error, what an ordinary program sends to an
//! administrator's window. PeerDesk itself stays an ordinary program (as
//! administrator it could not take files dragged onto it, and every start
//! would ask); a small helper copy of it runs as administrator while someone
//! with full access is connected, and does the clicking and typing.
//!
//! - Switching the setting on asks for administrator rights once ([`SETUP`]):
//!   a copy of the program goes to Program Files, where only administrators
//!   can change it, along with a scheduled task that starts it with those
//!   rights and without asking, also when nobody is at the computer, and the
//!   list of the devices that have full access. A device added later asks
//!   again.
//! - For a session the app opens a pipe and starts the task ([`connect`]). The
//!   helper ends when the pipe closes.
//! - The helper does not trust the app: any program of this Windows user can
//!   take the app's place, change it, or change its settings. It takes only
//!   input that a device on its own list signed for this computer and this
//!   connection (`peerdesk_net::sealed`); the app just carries it. What the
//!   app says itself can only hold input back or pick the monitor.
//!
//! What is left to such a program: showing the viewer a wrong picture, so that
//! its real clicks land on something else, and asking the person here for
//! administrator rights, as any program can.
//!
//! - Switching it off, or uninstalling, removes both ([`REMOVE`]).
//!
//! The helper is not replaced by updates. [`FORMAT`] is part of every name
//! here: when it changes, the old helper no longer counts and the setting has
//! to be switched on again ([`State::Renew`]). Format 1 (up to 0.9.4) took
//! input from whoever sat at the app's path, so it must go.
//!
//! The UAC question itself and the lock screen stay out of reach: those take
//! a Windows service.

pub const SETUP: &str = "--admin-setup";
pub const REMOVE: &str = "--admin-remove";
pub const HELPER: &str = "--admin-input";

/// How switching full access on went.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(windows), allow(dead_code))]
pub enum Setup {
    Ready,
    /// The person said no to Windows' question.
    Declined,
    /// This Windows account is not an administrator: only PeerDesk's own
    /// windows can be opened up.
    NotAdmin,
}

/// What the helper in Program Files is good for, compared with the settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
#[cfg_attr(not(windows), allow(dead_code))]
pub enum State {
    Ok,
    /// Full access is off, but its helper is still there.
    Left,
    /// It is from an older version, or does not know a device that has full
    /// access: an administrator has to allow it again.
    Renew,
}

/// What an administrator is asked to allow: these devices, on this computer.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct Grant {
    /// This computer's ID, which the devices sign their input for.
    pub host: String,
    /// ID and name.
    pub devices: Vec<(String, String)>,
    /// `Settings::language`, for the question.
    pub language: String,
}

#[cfg_attr(not(windows), allow(dead_code))]
impl Grant {
    /// As one command line argument: plain letters and digits, so that no name
    /// can break out of it.
    fn to_arg(&self) -> String {
        let json = serde_json::to_vec(self).expect("plain data always encodes");
        json.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn from_arg(arg: &str) -> anyhow::Result<Self> {
        let (pairs, []) = arg.as_bytes().as_chunks::<2>() else {
            anyhow::bail!("odd length");
        };
        let bytes = pairs
            .iter()
            .map(|p| Ok(u8::from_str_radix(std::str::from_utf8(p)?, 16)?))
            .collect::<anyhow::Result<Vec<u8>>>()?;
        Ok(serde_json::from_slice(&bytes)?)
    }
}

#[cfg(windows)]
pub use imp::{
    Link, allows, connect, helper_main, install, remains, remove, remove_main, serve, setup_main,
    state,
};

#[cfg(not(windows))]
pub fn install(_window: isize, _grant: &Grant) -> anyhow::Result<Setup> {
    Ok(Setup::NotAdmin)
}
#[cfg(not(windows))]
pub fn remains() -> bool {
    false
}
#[cfg(not(windows))]
pub fn state(_on: bool, _grant: &Grant) -> State {
    State::Ok
}
#[cfg(not(windows))]
pub fn remove(_window: isize) -> anyhow::Result<()> {
    Ok(())
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod imp {
    use std::{
        ffi::OsString,
        os::windows::{ffi::OsStringExt, io::AsRawHandle, process::CommandExt},
        path::{Path, PathBuf},
        time::Duration,
    };

    use anyhow::{Context, Result, bail, ensure};
    use peerdesk_net::{NodeId, parse_node_id, sealed::Opener};
    use peerdesk_proto::{InputEvent, SealedInput, clean_name};
    use serde::{Deserialize, Serialize};
    use tokio::{
        io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
        net::windows::named_pipe::{ClientOptions, NamedPipeServer, ServerOptions},
    };
    use windows::{
        Win32::{
            Foundation::{CloseHandle, ERROR_CANCELLED, HANDLE, HLOCAL, HWND, LocalFree},
            Security::{
                Authorization::{
                    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
                    SDDL_REVISION_1,
                },
                GetTokenInformation, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES,
                TOKEN_ELEVATION_TYPE, TOKEN_QUERY, TOKEN_USER, TokenElevationType,
                TokenElevationTypeLimited, TokenUser,
            },
            System::{
                Com::{COINIT_APARTMENTTHREADED, CoInitializeEx, CoTaskMemFree, CoUninitialize},
                Pipes::{GetNamedPipeClientProcessId, GetNamedPipeServerProcessId},
                SystemInformation::GetSystemDirectoryW,
                Threading::{
                    GetCurrentProcess, GetExitCodeProcess, INFINITE, OpenProcess, OpenProcessToken,
                    PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
                    QueryFullProcessImageNameW, WaitForSingleObject,
                },
            },
            UI::{
                Shell::{
                    FOLDERID_ProgramFiles, KF_FLAG_DEFAULT, SEE_MASK_NOASYNC,
                    SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, SHGetKnownFolderPath,
                    ShellExecuteExW,
                },
                WindowsAndMessaging::{
                    IDYES, MB_DEFBUTTON2, MB_ICONWARNING, MB_SETFOREGROUND, MB_TOPMOST, MB_YESNO,
                    MessageBoxW, SW_HIDE,
                },
            },
        },
        core::{HRESULT, HSTRING, PCWSTR, PWSTR, w},
    };

    use super::{Grant, HELPER, REMOVE, SETUP, Setup, State};
    use crate::i18n;

    /// Changes with what the app and the helper say to each other.
    const FORMAT: u32 = 2;
    /// Exit code of [`SETUP`]: the person said no to the list of devices.
    const DECLINED: i32 = 2;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    /// Starting a scheduled task takes a moment, more on a busy computer.
    const START_TIMEOUT: Duration = Duration::from_secs(15);

    // ----- names -----

    /// Not from the environment: that is the user's to change, and setup runs
    /// as administrator.
    fn folder() -> Result<PathBuf> {
        // SAFETY: returns a string we free after copying it.
        unsafe {
            let p = SHGetKnownFolderPath(&FOLDERID_ProgramFiles, KF_FLAG_DEFAULT, None)?;
            let dir = OsString::from_wide(p.as_wide());
            CoTaskMemFree(Some(p.as_ptr().cast()));
            Ok(PathBuf::from(dir).join("PeerDesk Admin"))
        }
    }

    fn helper_exe(dir: &Path, format: u32) -> PathBuf {
        dir.join(format!("peerdesk-admin-{format}.exe"))
    }

    /// The file with [`Allowed`], one for each user.
    fn list(dir: &Path, sid: &str, format: u32) -> PathBuf {
        dir.join(format!("{sid}.{format}.txt"))
    }

    fn task_name(sid: &str, format: u32) -> String {
        format!("PeerDesk Admin {format} {sid}")
    }

    fn pipe_name(sid: &str) -> String {
        format!(r"\\.\pipe\PeerDesk-admin-{FORMAT}-{sid}")
    }

    // ----- who is who -----

    fn token() -> Result<HANDLE> {
        let mut token = HANDLE::default();
        // SAFETY: writes the handle into a local; callers close it.
        unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }?;
        Ok(token)
    }

    /// The Windows user we run as.
    fn user() -> Result<String> {
        let token = token()?;
        let mut buf = [0u64; 32]; // aligned for the pointer in TOKEN_USER
        let mut len = 0;
        // SAFETY: the buffer is as long as stated and outlives the SID that
        // points into it; the string is freed after copying.
        unsafe {
            let read = GetTokenInformation(
                token,
                TokenUser,
                Some(buf.as_mut_ptr().cast()),
                size_of_val(&buf) as u32,
                &mut len,
            );
            let _ = CloseHandle(token);
            read?;
            let mut text = PWSTR::null();
            ConvertSidToStringSidW((*buf.as_ptr().cast::<TOKEN_USER>()).User.Sid, &mut text)?;
            let sid = text.to_string();
            LocalFree(Some(HLOCAL(text.0.cast())));
            Ok(sid?)
        }
    }

    /// Is this an administrator's account, now running without those rights?
    fn may_elevate() -> Result<bool> {
        let token = token()?;
        let mut kind = TOKEN_ELEVATION_TYPE::default();
        let mut len = 0;
        // SAFETY: writes into a local of the stated size.
        unsafe {
            let read = GetTokenInformation(
                token,
                TokenElevationType,
                Some((&raw mut kind).cast()),
                size_of_val(&kind) as u32,
                &mut len,
            );
            let _ = CloseHandle(token);
            read?;
        }
        Ok(kind == TokenElevationTypeLimited)
    }

    /// The program file of a process.
    fn image(pid: u32) -> Result<PathBuf> {
        let mut buf = [0u16; 1024];
        let mut len = buf.len() as u32;
        // SAFETY: the buffer is as long as stated; the handle is closed.
        unsafe {
            let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid)?;
            let read = QueryFullProcessImageNameW(
                process,
                PROCESS_NAME_WIN32,
                PWSTR(buf.as_mut_ptr()),
                &mut len,
            );
            let _ = CloseHandle(process);
            read?;
        }
        Ok(OsString::from_wide(&buf[..len as usize]).into())
    }

    fn same_file(a: &Path, b: &Path) -> bool {
        a.to_string_lossy().to_lowercase() == b.to_string_lossy().to_lowercase()
    }

    // ----- what an administrator allowed -----

    /// Kept next to the helper, where only administrators can change it.
    #[derive(Debug, Clone, PartialEq, Eq)]
    struct Allowed {
        /// The PeerDesk it works for. A lookup for the app, no protection.
        owner: PathBuf,
        host: NodeId,
        devices: Vec<NodeId>,
    }

    impl Allowed {
        fn to_text(&self) -> String {
            let mut lines = vec![
                self.owner.to_string_lossy().into_owned(),
                self.host.to_string(),
            ];
            lines.extend(self.devices.iter().map(ToString::to_string));
            lines.join("\n")
        }

        fn from_text(text: &str) -> Result<Self> {
            let mut lines = text.lines();
            Ok(Self {
                owner: lines.next().context("empty list")?.into(),
                host: parse_node_id(lines.next().context("no ID")?)?,
                devices: lines.map(parse_node_id).collect::<Result<_>>()?,
            })
        }

        fn read(dir: &Path, sid: &str) -> Result<Self> {
            Self::from_text(&std::fs::read_to_string(list(dir, sid, FORMAT))?)
        }

        /// Everything `grant` asks for is allowed.
        fn covers(&self, grant: &Grant) -> bool {
            let on_list = |id: &str| parse_node_id(id).is_ok_and(|id| self.devices.contains(&id));
            parse_node_id(&grant.host).is_ok_and(|h| h == self.host)
                && grant.devices.iter().all(|(id, _)| on_list(id))
        }
    }

    // ----- the app's side -----

    /// The helper is in place for this user and this copy of PeerDesk.
    fn installed() -> Option<Allowed> {
        let dir = folder().ok()?;
        let allowed = Allowed::read(&dir, &user().ok()?).ok()?;
        let ours = helper_exe(&dir, FORMAT).exists()
            && same_file(&allowed.owner, &image(std::process::id()).ok()?);
        ours.then_some(allowed)
    }

    /// The helper takes input that `device` signs for this computer, `host`.
    pub fn allows(host: NodeId, device: NodeId) -> bool {
        installed().is_some_and(|a| a.host == host && a.devices.contains(&device))
    }

    /// Something of the helper, of whatever version, is there for this user.
    pub fn remains() -> bool {
        let check = || -> Result<bool> {
            let (dir, sid) = (folder()?, user()?);
            Ok((1..=FORMAT).any(|f| list(&dir, &sid, f).exists()))
        };
        check().unwrap_or(false)
    }

    /// One from an older version is there for this user.
    fn outdated() -> bool {
        let check = || -> Result<bool> {
            let (dir, sid) = (folder()?, user()?);
            Ok((1..FORMAT).any(|f| list(&dir, &sid, f).exists()))
        };
        check().unwrap_or(false)
    }

    /// Does the helper fit the settings? `on`: full access is switched on.
    pub fn state(on: bool, grant: &Grant) -> State {
        if !on {
            return if remains() { State::Left } else { State::Ok };
        }
        let fits = !outdated() && installed().is_some_and(|a| a.covers(grant));
        // Without an administrator's account there never is a helper.
        if fits || (!remains() && !may_elevate().unwrap_or(false)) {
            State::Ok
        } else {
            State::Renew
        }
    }

    /// Put the helper in place for `grant`; Windows asks the person here
    /// first. Blocks until that is answered. `window`: the one the question
    /// belongs to.
    pub fn install(window: isize, grant: &Grant) -> Result<Setup> {
        let now = installed();
        if now.as_ref().is_some_and(|a| a.covers(grant)) && !outdated() {
            return Ok(Setup::Ready);
        }
        if !may_elevate()? && !peerdesk_input::runs_as_admin() {
            return Ok(Setup::NotAdmin);
        }
        // The copy in Program Files, once there is one: nobody but an
        // administrator can have changed that.
        let exe = match now {
            Some(_) => helper_exe(&folder()?, FORMAT),
            None => std::env::current_exe()?,
        };
        match run_as_admin(&exe, &format!("{SETUP} {}", grant.to_arg()), window)? {
            None => return Ok(Setup::Declined),
            Some(code) if code == DECLINED as u32 => return Ok(Setup::Declined),
            Some(0) => {}
            Some(code) => bail!("administrator step failed ({code})"),
        }
        ensure!(
            installed().is_some_and(|a| a.covers(grant)),
            "the administrator helper is not in place"
        );
        Ok(Setup::Ready)
    }

    /// Take the helper away again. Blocks like [`install`]; see [`remains`]
    /// for whether it worked.
    pub fn remove(window: isize) -> Result<()> {
        if remains() {
            match run_as_admin(&std::env::current_exe()?, REMOVE, window)? {
                None | Some(0) => {}
                Some(code) => bail!("administrator step failed ({code})"),
            }
        }
        Ok(())
    }

    /// Run `exe` with `args` as administrator, wait for it and return its exit
    /// code. `None`: the person said no.
    fn run_as_admin(exe: &Path, args: &str, window: isize) -> Result<Option<u32>> {
        let exe = HSTRING::from(exe.as_os_str());
        let args = HSTRING::from(args);
        let mut info = SHELLEXECUTEINFOW {
            cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
            fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC,
            hwnd: HWND(window as *mut _),
            lpVerb: w!("runas"),
            lpFile: PCWSTR(exe.as_ptr()),
            lpParameters: PCWSTR(args.as_ptr()),
            nShow: SW_HIDE.0,
            ..Default::default()
        };
        // SAFETY: the strings outlive the call; COM is set up for this thread
        // as the shell wants it, and the process handle is closed.
        unsafe {
            let com = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
            let started = ShellExecuteExW(&mut info);
            if com.is_ok() {
                CoUninitialize();
            }
            if let Err(e) = started {
                if e.code() == HRESULT::from_win32(ERROR_CANCELLED.0) {
                    return Ok(None);
                }
                return Err(e.into());
            }
            WaitForSingleObject(info.hProcess, INFINITE);
            let mut code = 1;
            let read = GetExitCodeProcess(info.hProcess, &mut code);
            let _ = CloseHandle(info.hProcess);
            read?;
            Ok(Some(code))
        }
    }

    /// The pipe the helper comes to. Unless told otherwise, Windows lets
    /// everybody on this computer open a pipe for reading, and whoever is
    /// there before the helper keeps it away (no input goes to them: see
    /// [`connect`]). So: this Windows user alone, and no program that runs
    /// with fewer rights than usual, such as a browser's sandbox.
    fn open_pipe(name: &str, sid: &str) -> std::io::Result<NamedPipeServer> {
        // All rights for the user and for nobody else; below medium
        // integrity neither reading nor writing.
        let rules = HSTRING::from(format!("D:P(A;;GA;;;{sid})S:(ML;;NWNR;;;ME)"));
        let mut descriptor = PSECURITY_DESCRIPTOR::default();
        // SAFETY: the descriptor is written into a local, is copied when
        // the pipe is made and freed after that; the attributes are only
        // read during the call.
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                &rules,
                SDDL_REVISION_1,
                &mut descriptor,
                None,
            )?;
            let mut attributes = SECURITY_ATTRIBUTES {
                nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: descriptor.0,
                bInheritHandle: false.into(),
            };
            let pipe = ServerOptions::new()
                .first_pipe_instance(true)
                .create_with_security_attributes_raw(name, (&raw mut attributes).cast());
            LocalFree(Some(HLOCAL(descriptor.0)));
            pipe
        }
    }

    // ----- what the two say to each other -----

    /// App to helper. The helper answers [`ToHelper::Begin`] with its
    /// challenge and [`KNOWS_TEXT`], and then sends one byte whenever something
    /// happens.
    #[derive(Debug, Serialize, Deserialize)]
    enum ToHelper {
        /// This device is connected.
        Begin { device: [u8; 32] },
        /// The monitor it controls (0 = the main one), or none: input is held
        /// back.
        Share(Option<u32>),
        /// What it sent.
        Input(SealedInput),
    }

    /// The person at this computer used the mouse or keyboard.
    const LOCAL_INPUT: u8 = 1;
    /// The viewer took the control back.
    const TAKEN_BACK: u8 = 2;
    /// Right behind the challenge: this helper knows [`InputEvent::Char`]. One
    /// put in place by 0.9.5 does not say it, and would end over a character.
    /// It stays until an administrator allows something again, so this is no
    /// reason for a new [`FORMAT`].
    const KNOWS_TEXT: u8 = 3;

    /// Far more than any [`ToHelper`] takes.
    const MAX_FRAME: usize = 512;

    fn frame(msg: &ToHelper) -> Vec<u8> {
        let body = postcard::to_stdvec(msg).expect("plain data always encodes");
        let mut out = (body.len() as u16).to_le_bytes().to_vec();
        out.extend_from_slice(&body);
        out
    }

    /// The first whole message in `buf`, taken out of it.
    fn next_frame(buf: &mut Vec<u8>) -> Result<Option<ToHelper>> {
        let Some((len, rest)) = buf.split_first_chunk::<2>() else {
            return Ok(None);
        };
        let len = usize::from(u16::from_le_bytes(*len));
        ensure!(len <= MAX_FRAME, "message too long");
        let Some(body) = rest.get(..len) else {
            return Ok(None);
        };
        let msg = postcard::from_bytes(body)?;
        buf.drain(..2 + len);
        Ok(Some(msg))
    }

    /// Start the helper for the connected `device` and wait until it is on the
    /// line.
    pub async fn connect(device: NodeId) -> Result<(NamedPipeServer, Hello)> {
        let sid = user()?;
        let name = pipe_name(&sid);
        // Another program must not be there first. Right after a session the
        // last pipe may not be quite gone.
        let mut tries = 0;
        let pipe = loop {
            match open_pipe(&name, &sid) {
                Ok(pipe) => break pipe,
                Err(_) if tries < 20 => tries += 1,
                Err(e) => return Err(e).context("helper pipe"),
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        };
        let task = task_name(&sid, FORMAT);
        tokio::task::spawn_blocking(move || schtasks(&["/Run", "/TN", &task])).await??;
        tokio::time::timeout(START_TIMEOUT, pipe.connect())
            .await
            .context("the helper did not start")??;
        let mut pid = 0;
        // SAFETY: a live pipe handle; writes into a local.
        unsafe { GetNamedPipeClientProcessId(HANDLE(pipe.as_raw_handle()), &mut pid) }?;
        // What is typed goes there: only to our helper.
        ensure!(
            same_file(&image(pid)?, &helper_exe(&folder()?, FORMAT)),
            "not our helper on the pipe"
        );
        let mut pipe = pipe;
        let hello = tokio::time::timeout(START_TIMEOUT, begin(&mut pipe, device))
            .await
            .context("the helper did not answer")??;
        Ok((pipe, hello))
    }

    /// What the helper says first.
    pub struct Hello {
        /// What the device has to sign.
        pub challenge: [u8; 32],
        /// It takes [`InputEvent::Char`].
        pub knows_text: bool,
    }

    async fn begin<P: AsyncRead + AsyncWrite + Unpin>(
        pipe: &mut P,
        device: NodeId,
    ) -> Result<Hello> {
        let device = *device.as_bytes();
        pipe.write_all(&frame(&ToHelper::Begin { device })).await?;
        let mut challenge = [0; 32];
        pipe.read_exact(&mut challenge).await?;
        // Written together with the challenge, so it is here already if it
        // comes at all.
        let next = tokio::time::timeout(Duration::from_millis(100), pipe.read_u8()).await;
        let knows_text = matches!(next, Ok(Ok(KNOWS_TEXT)));
        if matches!(next, Ok(Ok(LOCAL_INPUT))) {
            peerdesk_input::note_local_input();
        }
        Ok(Hello {
            challenge,
            knows_text,
        })
    }

    /// The way to the helper; it ends when this is dropped.
    pub struct Link {
        to: tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
        shared: Option<u32>,
    }

    impl Link {
        /// Input goes to this monitor from now on, or nowhere: then the helper
        /// lets go of every key and button.
        pub fn share(&mut self, monitor: Option<u32>) {
            if self.shared != monitor {
                self.shared = monitor;
                let _ = self.to.send(frame(&ToHelper::Share(monitor)));
            }
        }

        /// `false`: the helper is gone. Every signed event has to go there,
        /// also those that must not do anything: it counts them.
        pub fn pass(&mut self, sealed: SealedInput) -> bool {
            self.to.send(frame(&ToHelper::Input(sealed))).is_ok()
        }
    }

    /// Carry on with the helper until it ends or the link is dropped. Must be
    /// called within the async runtime.
    pub fn serve<P: AsyncRead + AsyncWrite + Send + 'static>(
        pipe: P,
    ) -> (Link, tokio::task::JoinHandle<()>) {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
        let task = tokio::spawn(async move {
            let (mut from, mut to) = tokio::io::split(pipe);
            let mut buf = [0u8; 64];
            loop {
                tokio::select! {
                    // What was sent before the link went still goes out:
                    // releases of the keys held, above all.
                    input = rx.recv() => match input {
                        Some(bytes) if to.write_all(&bytes).await.is_ok() => {}
                        _ => break,
                    },
                    n = from.read(&mut buf) => match n {
                        Ok(n @ 1..) => for what in &buf[..n] {
                            match *what {
                                TAKEN_BACK => peerdesk_input::forget_local_input(),
                                _ => peerdesk_input::note_local_input(),
                            }
                        },
                        _ => break,
                    },
                }
            }
            let _ = to.flush().await;
        });
        let link = Link {
            to: tx,
            shared: None,
        };
        (link, task)
    }

    // ----- as administrator -----

    fn system(program: &str) -> PathBuf {
        let mut buf = [0u16; 260];
        // SAFETY: writes into a local buffer of known length.
        let n = unsafe { GetSystemDirectoryW(Some(&mut buf)) } as usize;
        PathBuf::from(OsString::from_wide(&buf[..n.min(buf.len())])).join(program)
    }

    fn schtasks(args: &[&str]) -> Result<()> {
        let out = std::process::Command::new(system("schtasks.exe"))
            .args(args)
            .creation_flags(CREATE_NO_WINDOW)
            .output()?;
        if !out.status.success() {
            bail!(
                "schtasks {}: {}",
                args[0],
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        Ok(())
    }

    /// The task: nothing starts it but us, it runs as the user with all the
    /// rights that user has, on battery too, and at normal priority (tasks
    /// get a lower one otherwise, and the mouse would stutter).
    fn task_xml(sid: &str, exe: &Path) -> String {
        let exe = exe
            .to_string_lossy()
            .replace('&', "&amp;")
            .replace('<', "&lt;");
        format!(
            r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>PeerDesk full access: lets the connected device use administrators' windows. Remove it with the setting in PeerDesk.</Description>
  </RegistrationInfo>
  <Principals>
    <Principal id="Author">
      <UserId>{sid}</UserId>
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>Parallel</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>4</Priority>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{exe}</Command>
      <Arguments>{HELPER}</Arguments>
    </Exec>
  </Actions>
</Task>
"#
        )
    }

    /// `false`: the person said no.
    fn setup(grant: &Grant) -> Result<bool> {
        ensure!(peerdesk_input::runs_as_admin(), "not an administrator");
        let (dir, sid) = (folder()?, user()?);
        let me = image(std::process::id())?;
        let exe = helper_exe(&dir, FORMAT);
        let before = Allowed::read(&dir, &sid).ok();
        let devices = grant
            .devices
            .iter()
            .map(|(id, _)| parse_node_id(id))
            .collect::<Result<Vec<_>>>()?;
        // The app's list is not to be trusted: whoever is new on it is shown
        // here, in a window ordinary programs cannot click in.
        let known = |id: &NodeId| before.as_ref().is_some_and(|b| b.devices.contains(id));
        let new: Vec<String> = grant
            .devices
            .iter()
            .zip(&devices)
            .filter(|(_, id)| !known(id))
            .map(|((_, name), id)| match clean_name(name) {
                Some(name) => format!("{name}\n{id}"),
                None => id.to_string(),
            })
            .collect();
        if !new.is_empty() && !agreed(&new, &grant.language) {
            return Ok(false);
        }
        std::fs::create_dir_all(&dir)?;
        let owner = if same_file(&me, &exe) {
            before.context("no list")?.owner
        } else {
            std::fs::copy(&me, &exe)?;
            me
        };
        let xml = dir.join(format!("{sid}.xml"));
        let text: Vec<u8> = std::iter::once(0xFEFF)
            .chain(task_xml(&sid, &exe).encode_utf16())
            .flat_map(u16::to_le_bytes)
            .collect();
        std::fs::write(&xml, text)?;
        let created = schtasks(&[
            "/Create",
            "/F",
            "/TN",
            &task_name(&sid, FORMAT),
            "/XML",
            &xml.to_string_lossy(),
        ]);
        let _ = std::fs::remove_file(&xml);
        created?;
        // Last: its presence says that everything is in place.
        let allowed = Allowed {
            owner,
            host: parse_node_id(&grant.host)?,
            devices,
        };
        std::fs::write(list(&dir, &sid, FORMAT), allowed.to_text())?;
        for format in 1..FORMAT {
            clear(&dir, &sid, format)?;
        }
        Ok(true)
    }

    /// Ask the person here whether these devices may act as administrator.
    fn agreed(devices: &[String], language: &str) -> bool {
        i18n::set(language);
        let text = i18n::t(i18n::Text::AllowAdmin).replace("{devices}", &devices.join("\n\n"));
        let style = MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2 | MB_SETFOREGROUND | MB_TOPMOST;
        // SAFETY: the strings outlive the call.
        unsafe { MessageBoxW(None, &HSTRING::from(text), w!("PeerDesk"), style) == IDYES }
    }

    /// Take away what `format` put there for this user.
    fn clear(dir: &Path, sid: &str, format: u32) -> Result<()> {
        let list = list(dir, sid, format);
        if !list.exists() {
            return Ok(());
        }
        // Without it, a helper that is started anyway does nothing.
        std::fs::remove_file(&list)?;
        let task = schtasks(&["/Delete", "/F", "/TN", &task_name(sid, format)]);
        // Another Windows user may still have it on.
        let theirs = format!(".{format}.txt");
        let in_use = std::fs::read_dir(dir)?
            .flatten()
            .any(|f| f.file_name().to_string_lossy().ends_with(&theirs));
        if !in_use {
            let _ = std::fs::remove_file(helper_exe(dir, format));
        }
        task
    }

    fn unset() -> Result<()> {
        let (dir, sid) = (folder()?, user()?);
        let mut done = Ok(());
        for format in 1..=FORMAT {
            done = done.and(clear(&dir, &sid, format));
        }
        let _ = std::fs::remove_dir(&dir); // only when empty
        done
    }

    fn exit_code(r: Result<()>) -> i32 {
        match r {
            Ok(()) => 0,
            Err(e) => {
                eprintln!("{e:#}");
                1
            }
        }
    }

    /// `grant`: a [`Grant`] as [`Grant::to_arg`] writes it.
    pub fn setup_main(grant: Option<String>) -> i32 {
        let grant = grant.context("nothing to allow");
        match grant.and_then(|g| setup(&Grant::from_arg(&g)?)) {
            Ok(false) => DECLINED,
            other => exit_code(other.map(drop)),
        }
    }

    pub fn remove_main() -> i32 {
        exit_code(unset())
    }

    /// The helper: does what comes through the pipe until it closes.
    pub fn helper_main() -> i32 {
        peerdesk_input::enable_dpi_awareness();
        exit_code(
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(Into::into)
                .and_then(|rt| rt.block_on(help())),
        )
    }

    async fn help() -> Result<()> {
        let sid = user()?;
        // The pipe is there before the helper is started. It opens so that the
        // other end cannot act as us (tokio's default).
        let pipe = ClientOptions::new().open(pipe_name(&sid))?;
        let mut pid = 0;
        // SAFETY: a live pipe handle; writes into a local.
        unsafe { GetNamedPipeServerProcessId(HANDLE(pipe.as_raw_handle()), &mut pid) }?;
        let allowed = Allowed::read(&folder()?, &sid)?;
        // Only keeps two copies of PeerDesk apart. What protects this computer
        // is that every event has to be signed.
        ensure!(
            same_file(&allowed.owner, &image(pid)?),
            "not our PeerDesk on the pipe"
        );
        let _watch = peerdesk_input::LocalInputWatch::start()?;
        work(pipe, &allowed, OwnHands::default()).await
    }

    /// What the helper does with input it takes.
    trait Hands {
        fn share(&mut self, monitor: Option<u32>);
        fn act(&mut self, event: InputEvent);
        /// Release every key and button.
        fn let_go(&mut self);
    }

    #[derive(Default)]
    struct OwnHands {
        monitor: Option<u32>,
        injector: Option<peerdesk_input::Injector>,
    }

    impl Hands for OwnHands {
        fn share(&mut self, monitor: Option<u32>) {
            self.injector = None; // releases what it holds
            self.monitor = monitor;
        }

        fn act(&mut self, event: InputEvent) {
            let Some(monitor) = self.monitor else { return };
            if self.injector.is_none() {
                self.injector = peerdesk_input::Injector::new(monitor as usize).ok();
            }
            if let Some(injector) = &mut self.injector {
                // Refused on the UAC question, say: go on.
                let _ = injector.apply(event);
            }
        }

        fn let_go(&mut self) {
            if let Some(injector) = &mut self.injector {
                injector.release_all();
            }
        }
    }

    async fn work<P: AsyncRead + AsyncWrite>(
        pipe: P,
        allowed: &Allowed,
        mut hands: impl Hands,
    ) -> Result<()> {
        let (mut from, mut to) = tokio::io::split(pipe);
        let mut opener: Option<Opener> = None;
        let mut seen = peerdesk_input::local_input_mark();
        let mut tick = tokio::time::interval(Duration::from_millis(30));
        let mut buf = Vec::with_capacity(4096);
        loop {
            tokio::select! {
                n = from.read_buf(&mut buf) => {
                    if !matches!(n, Ok(1..)) {
                        return Ok(()); // the session is over
                    }
                    while let Some(msg) = next_frame(&mut buf)? {
                        match (msg, &mut opener) {
                            (ToHelper::Begin { device }, None) => {
                                let device = NodeId::from_bytes(&device)?;
                                ensure!(
                                    allowed.devices.contains(&device),
                                    "this device has no full access"
                                );
                                let new = Opener::new(device, allowed.host)?;
                                let mut hello = new.challenge().to_vec();
                                hello.push(KNOWS_TEXT);
                                to.write_all(&hello).await?;
                                opener = Some(new);
                            }
                            (ToHelper::Share(monitor), Some(_)) => hands.share(monitor),
                            (ToHelper::Input(sealed), Some(opener)) => {
                                let event = opener
                                    .open(&sealed)
                                    .context("input the device did not sign")?;
                                let before = peerdesk_input::local_input_mark();
                                hands.act(event);
                                if before != 0 && peerdesk_input::local_input_mark() == 0 {
                                    seen = 0;
                                    to.write_all(&[TAKEN_BACK]).await?;
                                }
                            }
                            _ => bail!("message out of turn"),
                        }
                    }
                }
                _ = tick.tick() => {
                    let now = peerdesk_input::local_input_mark();
                    if now != seen {
                        seen = now;
                        if now != 0 {
                            hands.let_go();
                            to.write_all(&[LOCAL_INPUT]).await?;
                        }
                    }
                }
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use windows::Win32::{
            Security::{
                Authorization::ConvertStringSidToSidW, DuplicateTokenEx, GetLengthSid,
                ImpersonateAnonymousToken, ImpersonateLoggedOnUser, PSID, RevertToSelf,
                SID_AND_ATTRIBUTES, SecurityImpersonation, SetTokenInformation, TOKEN_ALL_ACCESS,
                TOKEN_DUPLICATE, TOKEN_MANDATORY_LABEL, TokenImpersonation, TokenIntegrityLevel,
            },
            System::{SystemServices::SE_GROUP_INTEGRITY, Threading::GetCurrentThread},
        };

        use std::sync::{Arc, Mutex};

        use peerdesk_net::{SecretKey, sealed::Sealer};
        use peerdesk_proto::MouseButton;

        use super::*;

        /// Until dropped, this thread opens things as somebody else.
        struct Disguise;

        impl Disguise {
            /// Nobody in particular: what is left to another Windows user.
            fn anonymous() -> Self {
                // SAFETY: changes this thread only; `drop` takes it back.
                unsafe { ImpersonateAnonymousToken(GetCurrentThread()) }.unwrap();
                Self
            }

            /// This user with as few rights as a program in a sandbox has.
            fn sandboxed() -> Self {
                // SAFETY: handles and the SID are ours and freed here; the
                // label is read during the call. Changes this thread only.
                unsafe {
                    let mut own = HANDLE::default();
                    let rights = TOKEN_DUPLICATE | TOKEN_QUERY;
                    OpenProcessToken(GetCurrentProcess(), rights, &mut own).unwrap();
                    let mut copy = HANDLE::default();
                    DuplicateTokenEx(
                        own,
                        TOKEN_ALL_ACCESS,
                        None,
                        SecurityImpersonation,
                        TokenImpersonation,
                        &mut copy,
                    )
                    .unwrap();
                    let mut low = PSID::default();
                    ConvertStringSidToSidW(w!("S-1-16-4096"), &mut low).unwrap();
                    let label = TOKEN_MANDATORY_LABEL {
                        Label: SID_AND_ATTRIBUTES {
                            Sid: low,
                            Attributes: SE_GROUP_INTEGRITY as u32,
                        },
                    };
                    SetTokenInformation(
                        copy,
                        TokenIntegrityLevel,
                        (&raw const label).cast(),
                        size_of_val(&label) as u32 + GetLengthSid(low),
                    )
                    .unwrap();
                    ImpersonateLoggedOnUser(copy).unwrap();
                    LocalFree(Some(HLOCAL(low.0)));
                    let _ = CloseHandle(copy);
                    let _ = CloseHandle(own);
                }
                Self
            }
        }

        impl Drop for Disguise {
            fn drop(&mut self) {
                // SAFETY: back to what this thread was.
                unsafe { RevertToSelf() }.unwrap();
            }
        }

        /// Only this Windows user gets onto the helper's pipe: nobody else on
        /// this computer, and no program held in a sandbox. Either could
        /// otherwise sit there in the helper's place.
        #[tokio::test]
        async fn the_pipe_is_for_this_user_alone() {
            let name = format!(r"\\.\pipe\PeerDesk-test-own-{}", std::process::id());
            let mut server = open_pipe(&name, &user().unwrap()).unwrap();
            type Other = fn() -> Disguise;
            let others = [
                ("another user", Disguise::anonymous as Other),
                ("a sandboxed program", Disguise::sandboxed),
            ];
            for (who, disguise) in others {
                let refused = {
                    let _other = disguise();
                    std::fs::OpenOptions::new().read(true).open(&name)
                };
                let refused = refused.err().map(|e| e.kind());
                assert_eq!(refused, Some(std::io::ErrorKind::PermissionDenied), "{who}");
            }
            // The helper is this user, with more rights and never fewer.
            let mut client = ClientOptions::new().open(&name).unwrap();
            server.connect().await.unwrap();
            let mut got = [0u8; 1];
            client.write_all(&[7]).await.unwrap();
            server.read_exact(&mut got).await.unwrap();
            assert_eq!(got, [7]);
            server.write_all(&[8]).await.unwrap();
            client.read_exact(&mut got).await.unwrap();
            assert_eq!(got, [8]);
        }

        #[test]
        fn knows_itself() {
            let me = image(std::process::id()).unwrap();
            assert!(same_file(&me, &std::env::current_exe().unwrap()));
            assert!(user().unwrap().starts_with("S-1-5-"));
            assert!(folder().unwrap().is_absolute());
            assert!(system("schtasks.exe").exists());
        }

        #[test]
        fn task_runs_the_helper_with_all_rights() {
            let xml = task_xml("S-1-5-21-1", Path::new(r"C:\A & B\x.exe"));
            assert!(xml.contains("<UserId>S-1-5-21-1</UserId>"));
            assert!(xml.contains("<RunLevel>HighestAvailable</RunLevel>"));
            assert!(xml.contains(r"<Command>C:\A &amp; B\x.exe</Command>"));
            assert!(xml.contains(&format!("<Arguments>{HELPER}</Arguments>")));
        }

        /// The app's end: input goes out in order, also what was sent right
        /// before the relay is dropped, and then the pipe closes.
        #[tokio::test]
        async fn the_last_input_still_goes_out() {
            let name = format!(r"\\.\pipe\PeerDesk-test-{}", std::process::id());
            let server = ServerOptions::new()
                .first_pipe_instance(true)
                .create(&name)
                .unwrap();
            let mut client = ClientOptions::new().open(&name).unwrap();
            server.connect().await.unwrap();
            let (mut link, _task) = serve(server);
            let mut sealer = Sealer::new(key(2), key(1).public(), [0; 32]);
            let (first, second) = (sealer.seal(click(true)), sealer.seal(click(false)));
            assert!(link.pass(first.clone()) && link.pass(second.clone()));
            drop(link);
            let mut got = Vec::new();
            // A closed pipe is an error on Windows, after everything was read.
            let _ = client.read_to_end(&mut got).await;
            let sent = [ToHelper::Input(first), ToHelper::Input(second)];
            assert_eq!(got, sent.each_ref().map(frame).concat());
        }

        fn key(n: u8) -> SecretKey {
            SecretKey::from_bytes(&[n; 32])
        }

        fn click(down: bool) -> InputEvent {
            InputEvent::MouseButton {
                button: MouseButton::Left,
                down,
            }
        }

        /// Writes down what the helper would do.
        #[derive(Clone, Default)]
        struct Notes(Arc<Mutex<(Option<u32>, Vec<InputEvent>)>>);

        impl Hands for Notes {
            fn share(&mut self, monitor: Option<u32>) {
                self.0.lock().unwrap().0 = monitor;
            }
            fn act(&mut self, event: InputEvent) {
                let mut notes = self.0.lock().unwrap();
                if notes.0.is_some() {
                    notes.1.push(event);
                }
            }
            fn let_go(&mut self) {}
        }

        /// A helper on this computer (1) that device 2 has full access to, and
        /// the app's end of its pipe.
        fn helper() -> (
            tokio::io::DuplexStream,
            Notes,
            tokio::task::JoinHandle<Result<()>>,
        ) {
            let (app, helper) = tokio::io::duplex(4096);
            let notes = Notes::default();
            let allowed = Allowed {
                owner: PathBuf::new(),
                host: key(1).public(),
                devices: vec![key(2).public()],
            };
            let hands = notes.clone();
            let task = tokio::spawn(async move { work(helper, &allowed, hands).await });
            (app, notes, task)
        }

        #[tokio::test]
        async fn the_helper_does_what_the_device_signed() {
            let (mut app, notes, task) = helper();
            let hello = begin(&mut app, key(2).public()).await.unwrap();
            assert!(hello.knows_text);
            let mut sealer = Sealer::new(key(2), key(1).public(), hello.challenge);
            let (mut link, served) = serve(app);
            // Counted, but not done: nothing is shared yet, and later again.
            assert!(link.pass(sealer.seal(click(true))));
            link.share(Some(0));
            assert!(link.pass(sealer.seal(click(true))));
            assert!(link.pass(sealer.seal(click(false))));
            assert!(link.pass(sealer.seal(InputEvent::Char('ğ'))));
            link.share(None);
            assert!(link.pass(sealer.seal(click(true))));
            drop(link);
            served.await.unwrap();
            task.await.unwrap().unwrap();
            assert_eq!(
                notes.0.lock().unwrap().1,
                [click(true), click(false), InputEvent::Char('ğ')]
            );
        }

        /// One that 0.9.5 put in place sends the challenge and nothing more.
        #[tokio::test]
        async fn an_older_helper_does_not_know_characters() {
            let (mut app, mut old) = tokio::io::duplex(4096);
            old.write_all(&[7; 32]).await.unwrap();
            let hello = begin(&mut app, key(2).public()).await.unwrap();
            assert_eq!(hello.challenge, [7; 32]);
            assert!(!hello.knows_text);
        }

        /// A program in the app's place, with everything the app has: its key,
        /// its settings and its end of the pipe.
        #[tokio::test]
        async fn the_helper_does_nothing_for_another_program() {
            // The computer's own key, and one that the program made up.
            for forger in [1, 3] {
                let (mut app, notes, task) = helper();
                let hello = begin(&mut app, key(2).public()).await.unwrap();
                let mut sealer = Sealer::new(key(forger), key(1).public(), hello.challenge);
                let (mut link, _served) = serve(app);
                link.share(Some(0));
                link.pass(sealer.seal(click(true)));
                assert!(task.await.unwrap().is_err());
                assert!(notes.0.lock().unwrap().1.is_empty());
            }
            // A device of its own, put into the settings.
            let (mut app, _notes, task) = helper();
            assert!(begin(&mut app, key(3).public()).await.is_err());
            assert!(task.await.unwrap().is_err());
            // Input from an earlier session.
            let (mut app, _notes, _task) = helper();
            let old = begin(&mut app, key(2).public()).await.unwrap().challenge;
            let replayed = Sealer::new(key(2), key(1).public(), old).seal(click(true));
            let (mut app, notes, task) = helper();
            begin(&mut app, key(2).public()).await.unwrap();
            let (mut link, _served) = serve(app);
            link.share(Some(0));
            link.pass(replayed);
            assert!(task.await.unwrap().is_err());
            assert!(notes.0.lock().unwrap().1.is_empty());
        }

        /// What helpers up to 0.9.4 obeyed: plain input, without a word.
        #[tokio::test]
        async fn the_helper_does_not_take_plain_input() {
            let (mut app, notes, task) = helper();
            app.write_all(&[0; 17]).await.unwrap();
            drop(app);
            assert!(task.await.unwrap().is_err());
            assert!(notes.0.lock().unwrap().1.is_empty());
        }

        #[test]
        fn the_list_of_devices_survives_the_file() {
            let allowed = Allowed {
                owner: r"C:\Users\Ayşe\PeerDesk\peerdesk-app.exe".into(),
                host: key(1).public(),
                devices: vec![key(2).public(), key(3).public()],
            };
            assert_eq!(Allowed::from_text(&allowed.to_text()).unwrap(), allowed);
            assert!(Allowed::from_text("C:\\x.exe").is_err()); // format 1
            let grant = |host: u8, devices: &[u8]| Grant {
                host: key(host).public().to_string(),
                devices: devices
                    .iter()
                    .map(|d| (key(*d).public().to_string(), String::new()))
                    .collect(),
                language: "en".into(),
            };
            assert!(allowed.covers(&grant(1, &[])) && allowed.covers(&grant(1, &[3])));
            assert!(!allowed.covers(&grant(1, &[2, 4])) && !allowed.covers(&grant(2, &[2])));
        }

        #[test]
        fn a_grant_is_one_harmless_argument() {
            let grant = Grant {
                host: "h".into(),
                devices: vec![("i".into(), "\" --admin-remove ç".into())],
                language: "tr".into(),
            };
            let arg = grant.to_arg();
            assert!(arg.bytes().all(|b| b.is_ascii_hexdigit()));
            assert_eq!(Grant::from_arg(&arg).unwrap().devices, grant.devices);
            assert!(Grant::from_arg("abc").is_err() && Grant::from_arg("zz").is_err());
        }

        #[test]
        fn frames_come_out_whole() {
            let mut buf = frame(&ToHelper::Share(Some(3)));
            let last = buf.pop().unwrap();
            assert!(next_frame(&mut buf).unwrap().is_none());
            buf.push(last);
            assert!(matches!(
                next_frame(&mut buf).unwrap(),
                Some(ToHelper::Share(Some(3)))
            ));
            assert!(buf.is_empty());
            assert!(next_frame(&mut vec![0xff; 4]).is_err());
        }
    }
}
