//! Telling the people signed in to this Endpoint about a Remote Shell. A Remote Shell runs only
//! while everyone signed in has been told, so a problem here is an error, never "nobody".

use std::future::Future;
use std::time::Duration;

use anyhow::Context;

/// Someone signed in: at the screen (locked included), disconnected or over SSH.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Person {
    /// Tells one sign-in from another, also of the same user.
    pub session: String,
    pub user: String,
    /// At a desktop, so told with a window; otherwise at a terminal.
    pub desktop: bool,
}

/// The OS calls behind the notices, so that the rules can be tested without real sessions.
pub trait Notices: Send + Sync + 'static {
    fn signed_in(&self) -> impl Future<Output = anyhow::Result<Vec<Person>>> + Send;
    /// Shows `text` to all of `people`; an error if anyone could not be told.
    fn notify(
        &self,
        people: &[Person],
        text: &str,
    ) -> impl Future<Output = anyhow::Result<()>> + Send;
}

pub struct System;

const TIMEOUT: Duration = Duration::from_secs(5);

impl Notices for System {
    async fn signed_in(&self) -> anyhow::Result<Vec<Person>> {
        tokio::time::timeout(TIMEOUT, os::signed_in())
            .await
            .context("listing who is signed in took too long")?
            .context("cannot tell who is signed in")
    }

    async fn notify(&self, people: &[Person], text: &str) -> anyhow::Result<()> {
        tokio::time::timeout(TIMEOUT, os::notify(people, text))
            .await
            .context("showing a notice took too long")?
            .context("cannot show a notice")
    }
}

/// Runs a system tool to its end and returns its output; `input` goes to its stdin.
#[cfg(unix)]
async fn tool(name: &str, args: &[&str], input: &str) -> anyhow::Result<String> {
    use std::process::Stdio;
    use tokio::io::AsyncWriteExt;
    let mut child = tokio::process::Command::new(crate::system_tool::system_tool(name))
        .args(args)
        .env("LC_ALL", "C.UTF-8")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .with_context(|| name.to_owned())?;
    let mut stdin = child.stdin.take().expect("piped");
    // A tool that reads no input may be gone already.
    let _ = stdin.write_all(input.as_bytes()).await;
    drop(stdin);
    let out = child.wait_with_output().await?;
    anyhow::ensure!(
        out.status.success(),
        "{name}: {} {}",
        out.status,
        String::from_utf8_lossy(&out.stderr).trim()
    );
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Writes to every terminal, so once is enough for any number of people.
#[cfg(unix)]
async fn wall(people: &[Person], text: &str) -> anyhow::Result<()> {
    if people.iter().any(|p| !p.desktop) {
        tool("wall", &[], &format!("{text}\n")).await?;
    }
    Ok(())
}

#[cfg(not(any(windows, target_os = "macos")))]
mod os {
    use super::*;

    pub async fn signed_in() -> anyhow::Result<Vec<Person>> {
        let mut people = Vec::new();
        for id in sessions().await? {
            // Not `-p Id,Name`, which prints nothing.
            #[rustfmt::skip]
            let show = [
                "show-session", &id, "-p", "Id", "-p", "Name", "-p", "Class", "-p", "Type", "-p", "State",
            ];
            match tool("loginctl", &show, "").await.and_then(|p| person(&p)) {
                Ok(person) => people.extend(person),
                // It may have ended since the list was made. Otherwise someone may go untold.
                Err(e) if sessions().await?.contains(&id) => return Err(e),
                Err(_) => {}
            }
        }
        Ok(people)
    }

    async fn sessions() -> anyhow::Result<Vec<String>> {
        let list = tool("loginctl", &["list-sessions", "--no-legend"], "").await?;
        let ids = list.lines().filter_map(|l| l.split_whitespace().next());
        Ok(ids.map(str::to_owned).collect())
    }

    /// The person behind a `loginctl show-session`, unless it is a login screen, a background
    /// session or one already signed out.
    pub(super) fn person(properties: &str) -> anyhow::Result<Option<Person>> {
        let get = |key: &str| {
            properties
                .lines()
                .find_map(|l| l.strip_prefix(key)?.strip_prefix('='))
                .with_context(|| format!("loginctl shows no {key}"))
        };
        let (class, state) = (get("Class")?, get("State")?);
        let person = Person {
            session: get("Id")?.to_owned(),
            user: get("Name")?.to_owned(),
            desktop: matches!(get("Type")?, "x11" | "wayland" | "mir"),
        };
        // `user`, and `user-early` for one that may sign in while the system starts.
        let user = class == "user" || class.starts_with("user-");
        Ok((user && state != "closing").then_some(person))
    }

    pub async fn notify(people: &[Person], text: &str) -> anyhow::Result<()> {
        // A notification's body may have markup.
        let body = text
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;");
        for p in people.iter().filter(|p| p.desktop) {
            let uid = tool("id", &["-u", "--", &p.user], "").await?;
            let bus = format!(
                "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/{}/bus",
                uid.trim()
            );
            // As that user, since a user's bus takes no one else. Urgency 2 is critical and
            // timeout 0 is never: it stays until dismissed.
            #[rustfmt::skip]
            let args = [
                "-u", &p.user, "--", "env", &bus, "busctl", "--user", "--", "call",
                "org.freedesktop.Notifications", "/org/freedesktop/Notifications",
                "org.freedesktop.Notifications", "Notify", "susssasa{sv}i",
                "ValenceRMM", "0", "dialog-warning", "ValenceRMM", &body,
                "0", "1", "urgency", "y", "2", "0",
            ];
            tool("runuser", &args, "").await?;
        }
        wall(people, text).await
    }
}

#[cfg(target_os = "macos")]
mod os {
    use super::*;

    pub async fn signed_in() -> anyhow::Result<Vec<Person>> {
        Ok(tool("who", &[], "")
            .await?
            .lines()
            .filter_map(person)
            .collect())
    }

    /// The person behind a line of `who`: user, terminal and login time.
    pub(super) fn person(line: &str) -> Option<Person> {
        let mut words = line.split_whitespace();
        let (user, terminal) = (words.next()?, words.next()?);
        // Such as `_mbsetupuser`, the Setup Assistant.
        (!user.starts_with('_')).then(|| Person {
            session: line.to_owned(),
            user: user.to_owned(),
            desktop: terminal == "console",
        })
    }

    pub async fn notify(people: &[Person], text: &str) -> anyhow::Result<()> {
        for p in people.iter().filter(|p| p.desktop) {
            let uid = tool("id", &["-u", &p.user], "").await?;
            let uid = uid.trim();
            let user = format!("#{uid}");
            // The text is an argument of the script, never part of it.
            #[rustfmt::skip]
            let args = [
                "asuser", uid, "/usr/bin/sudo", "-u", &user, "/usr/bin/osascript",
                "-e", "on run argv",
                "-e", "display dialog (item 1 of argv) with title \"ValenceRMM\" buttons {\"OK\"} default button 1 with icon caution",
                "-e", "end run",
                "--", text,
            ];
            let mut child =
                tokio::process::Command::new(crate::system_tool::system_tool("launchctl"))
                    .args(args)
                    .stdin(std::process::Stdio::null())
                    .spawn()?;
            // It runs until the dialog is dismissed. Ending with an error by now means no dialog.
            match tokio::time::timeout(Duration::from_secs(1), child.wait()).await {
                Ok(status) => anyhow::ensure!(status?.success(), "osascript failed"),
                Err(_) => drop(tokio::spawn(async move { child.wait().await })),
            }
        }
        wall(people, text).await
    }
}

#[cfg(windows)]
mod os {
    use super::*;
    use std::ptr::{null_mut, slice_from_raw_parts};
    use windows_sys::Win32::System::RemoteDesktop::*;
    use windows_sys::Win32::UI::WindowsAndMessaging::MB_ICONINFORMATION;

    pub async fn signed_in() -> anyhow::Result<Vec<Person>> {
        tokio::task::spawn_blocking(sessions).await?
    }

    fn sessions() -> anyhow::Result<Vec<Person>> {
        let (mut list, mut count) = (null_mut(), 0);
        // SAFETY: both out pointers are valid; on success `list` has `count` entries until freed.
        let ok = unsafe { WTSEnumerateSessionsW(null_mut(), 0, 1, &mut list, &mut count) };
        anyhow::ensure!(ok != 0, std::io::Error::last_os_error());
        // SAFETY: as above.
        let sessions = unsafe { &*slice_from_raw_parts(list, count as usize) };
        let people = sessions
            .iter()
            .filter(|s| matches!(s.State, WTSActive | WTSDisconnected | WTSIdle | WTSShadow))
            .map(|s| Ok((s.SessionId, user(s.SessionId)?)))
            .collect::<anyhow::Result<Vec<_>>>();
        // SAFETY: allocated by WTSEnumerateSessionsW and no longer used.
        unsafe { WTSFreeMemory(list.cast()) };
        Ok(people?
            .into_iter()
            // The services' session and a sign-in screen have no user.
            .filter(|(_, user)| !user.is_empty())
            .map(|(id, user)| Person {
                session: id.to_string(),
                user,
                desktop: true,
            })
            .collect())
    }

    fn user(session: u32) -> anyhow::Result<String> {
        let (mut name, mut bytes) = (null_mut(), 0);
        // SAFETY: both out pointers are valid; on success `name` has `bytes` bytes until freed.
        let ok = unsafe {
            WTSQuerySessionInformationW(null_mut(), session, WTSUserName, &mut name, &mut bytes)
        };
        if ok == 0 {
            let e = std::io::Error::last_os_error();
            // ERROR_FILE_NOT_FOUND: it ended since the list was made.
            return if e.raw_os_error() == Some(2) {
                Ok(String::new())
            } else {
                Err(e.into())
            };
        }
        // SAFETY: as above.
        let text = unsafe { &*slice_from_raw_parts(name, bytes as usize / 2) };
        let text = String::from_utf16_lossy(text);
        // SAFETY: allocated by WTSQuerySessionInformationW and no longer used.
        unsafe { WTSFreeMemory(name.cast()) };
        Ok(text.trim_end_matches('\0').to_owned())
    }

    pub async fn notify(people: &[Person], text: &str) -> anyhow::Result<()> {
        let sessions: Vec<u32> = people
            .iter()
            .map(|p| p.session.parse())
            .collect::<Result<_, _>>()?;
        let text = text.to_owned();
        tokio::task::spawn_blocking(move || {
            let title: Vec<u16> = "ValenceRMM".encode_utf16().collect();
            let text: Vec<u16> = text.encode_utf16().collect();
            for session in sessions {
                let mut answer = 0;
                // Not waiting for the answer, and no time limit: a locked or disconnected person
                // finds it on coming back.
                // SAFETY: the lengths are the strings' sizes in bytes; `answer` is valid.
                let ok = unsafe {
                    WTSSendMessageW(
                        null_mut(),
                        session,
                        title.as_ptr(),
                        size_of_val(&title[..]) as u32,
                        text.as_ptr(),
                        size_of_val(&text[..]) as u32,
                        MB_ICONINFORMATION,
                        0,
                        &mut answer,
                        0,
                    )
                };
                anyhow::ensure!(ok != 0, std::io::Error::last_os_error());
            }
            Ok(())
        })
        .await?
    }
}

#[cfg(test)]
mod tests {
    #[cfg(target_os = "linux")]
    #[test]
    fn people_are_user_sessions_only() {
        let person = |class: &str, kind: &str, state: &str| {
            super::os::person(&format!(
                "Id=3\nName=ann\nType={kind}\nClass={class}\nState={state}\n"
            ))
            .unwrap()
        };
        assert!(person("user", "wayland", "active").unwrap().desktop);
        // Locked or switched away from: `online`.
        assert!(person("user", "x11", "online").unwrap().desktop);
        assert!(!person("user", "tty", "active").unwrap().desktop);
        for class in ["greeter", "manager", "background", "lock-screen"] {
            assert_eq!(person(class, "wayland", "active"), None, "{class}");
        }
        assert_eq!(person("user", "tty", "closing"), None);
        // Not "nobody": someone would go untold.
        assert!(super::os::person("").is_err());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn people_are_told_apart_by_terminal() {
        let person = super::os::person;
        assert!(person("ann  console  Dec 25 13:36").unwrap().desktop);
        assert!(!person("ann  ttys001  Dec 25 13:36").unwrap().desktop);
        assert_eq!(person("_mbsetupuser  console  Dec 25 13:36"), None);
    }

    // Only lists: showing a notice would disturb whoever runs the tests.
    #[cfg(any(windows, target_os = "macos"))]
    #[tokio::test]
    async fn lists_who_is_signed_in() {
        use super::Notices;
        super::System.signed_in().await.unwrap();
    }
}
