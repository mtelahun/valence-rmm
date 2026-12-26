//! Telling the people signed in to this Endpoint about a Remote Shell, and asking them first
//! when the Server says so. A Remote Shell runs only
//! while everyone signed in has been told, so a problem here is an error, never "nobody".

use std::future::Future;
use std::time::Duration;

use anyhow::Context;
use tokio::task::JoinSet;

/// Someone signed in: at the screen (locked included), disconnected or over SSH.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Person {
    /// Tells one sign-in from another, also of the same user.
    pub session: String,
    pub user: String,
    /// At a desktop, so told with a window; otherwise at a terminal.
    pub desktop: bool,
}

/// What came back from a Prompt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer {
    Yes,
    No,
    /// Nobody answered in time.
    None,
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
    /// Asks all of `people`, who are at a desktop, at once. The first answer decides; an error
    /// if none of them could be asked.
    fn ask(
        &self,
        people: &[Person],
        question: &str,
    ) -> impl Future<Output = anyhow::Result<Answer>> + Send;
}

pub struct System;

const TIMEOUT: Duration = Duration::from_secs(5);
/// How long a Prompt may take to be answered.
const ANSWER_WITHIN: Duration = Duration::from_secs(30);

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

    async fn ask(&self, people: &[Person], question: &str) -> anyhow::Result<Answer> {
        let mut asked = JoinSet::new();
        for p in people {
            asked.spawn(os::ask(p.clone(), question.to_owned()));
        }
        first_answer(asked).await
    }
}

/// The first Yes or No. Limits the time itself: Windows shows a second Prompt only after the
/// first is closed, and starts its time then.
async fn first_answer(mut asked: JoinSet<anyhow::Result<Answer>>) -> anyhow::Result<Answer> {
    let mut result = Err(anyhow::anyhow!("nobody to ask"));
    let answers = async {
        while let Some(answer) = asked.join_next().await {
            match answer.map_err(anyhow::Error::from).and_then(|a| a) {
                Ok(Answer::None) => result = Ok(Answer::None),
                Ok(answer) => return Ok(answer),
                // Someone else may still answer.
                Err(e) if result.is_err() => result = Err(e),
                Err(_) => {}
            }
        }
        result
    };
    tokio::time::timeout(ANSWER_WITHIN, answers)
        .await
        .unwrap_or(Ok(Answer::None))
}

/// Runs a system tool to its end and returns its output.
#[cfg(unix)]
async fn tool(name: &str, args: &[&str]) -> anyhow::Result<String> {
    use std::process::Stdio;
    let out = tokio::process::Command::new(crate::system_tool::system_tool(name))
        .args(args)
        .env("LC_ALL", "C.UTF-8")
        .stdin(Stdio::null())
        .kill_on_drop(true)
        .output()
        .await
        .with_context(|| name.to_owned())?;
    anyhow::ensure!(
        out.status.success(),
        "{name}: {} {}",
        out.status,
        String::from_utf8_lossy(&out.stderr).trim()
    );
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Not with `wall`: it knows only the terminals the system lists, and reports success without one.
#[cfg(unix)]
fn write_to_terminal(path: &std::path::Path, text: &str) -> anyhow::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .write(true)
        // One whose output is stopped (Ctrl+S) must not hold up the Agent.
        .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(path)
        .and_then(|mut terminal| terminal.write_all(format!("\r\n\x07{text}\r\n").as_bytes()))
        .with_context(|| path.display().to_string())
}

#[cfg(not(any(windows, target_os = "macos")))]
mod os {
    use super::*;
    use std::collections::BTreeSet;
    use std::path::PathBuf;

    pub async fn signed_in() -> anyhow::Result<Vec<Person>> {
        let mut people = Vec::new();
        for id in sessions().await? {
            // Not `-p Id,Name`, which prints nothing.
            #[rustfmt::skip]
            let show = [
                "show-session", &id, "-p", "Id", "-p", "Name", "-p", "Class", "-p", "Type", "-p", "State",
                "-p", "Service",
            ];
            match tool("loginctl", &show).await.and_then(|p| person(&p)) {
                // A command or a file transfer over SSH: nobody is looking.
                Ok(Some((_, true))) if terminals(&id)?.is_empty() => {}
                Ok(person) => people.extend(person.map(|(person, _)| person)),
                // It may have ended since the list was made. Otherwise someone may go untold.
                Err(e) if sessions().await?.contains(&id) => return Err(e),
                Err(_) => {}
            }
        }
        Ok(people)
    }

    async fn sessions() -> anyhow::Result<Vec<String>> {
        let list = tool("loginctl", &["list-sessions", "--no-legend"]).await?;
        let ids = list.lines().filter_map(|l| l.split_whitespace().next());
        Ok(ids.map(str::to_owned).collect())
    }

    /// The person behind a `loginctl show-session`, unless it is a login screen, a background
    /// session or one already signed out. Also whether they came over SSH.
    pub(super) fn person(properties: &str) -> anyhow::Result<Option<(Person, bool)>> {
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
        let ssh = get("Service")? == "sshd";
        Ok((user && state != "closing").then_some((person, ssh)))
    }

    /// The terminals that a session's processes run on. logind doesn't always know them.
    fn terminals(session: &str) -> anyhow::Result<BTreeSet<PathBuf>> {
        let scope = format!("session-{session}.scope");
        let mut found = BTreeSet::new();
        for entry in std::fs::read_dir("/proc")? {
            let process = entry?.path();
            // One that isn't a process, or has ended since.
            let Ok(cgroup) = std::fs::read_to_string(process.join("cgroup")) else {
                continue;
            };
            if cgroup.lines().any(|l| l.split('/').any(|p| p == scope)) {
                let stat = std::fs::read_to_string(process.join("stat")).unwrap_or_default();
                found.extend(terminal(&stat));
            }
        }
        Ok(found)
    }

    /// The controlling terminal in a `/proc/<pid>/stat`.
    pub(super) fn terminal(stat: &str) -> Option<PathBuf> {
        // After the name, which can hold anything: state, parent, group, session, terminal.
        let device = stat.rsplit_once(')')?.1.split_whitespace().nth(4)?;
        let device = device.parse::<i32>().ok()? as u32;
        let (major, minor) = (device >> 8 & 0xfff, device & 0xff | device >> 12 & 0xfff00);
        match major {
            0 => None,
            136..=143 => Some(format!("/dev/pts/{}", (major - 136) * 256 + minor).into()),
            _ => std::fs::read_to_string(format!("/sys/dev/char/{major}:{minor}/uevent"))
                .ok()?
                .lines()
                .find_map(|l| Some(PathBuf::from("/dev").join(l.strip_prefix("DEVNAME=")?))),
        }
    }

    pub async fn notify(people: &[Person], text: &str) -> anyhow::Result<()> {
        // A notification's body may have markup.
        let body = text
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;");
        for p in people.iter().filter(|p| p.desktop) {
            let uid = tool("id", &["-u", "--", &p.user]).await?;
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
            tool("runuser", &args).await?;
        }
        for p in people.iter().filter(|p| !p.desktop) {
            let terminals = terminals(&p.session)?;
            let written = terminals.iter().map(|t| write_to_terminal(t, text));
            // One is enough: another may have closed since.
            written
                .reduce(|a, b| a.or(b))
                .with_context(|| format!("session {} has no terminal", p.session))??;
        }
        Ok(())
    }

    pub async fn ask(_: Person, _: String) -> anyhow::Result<Answer> {
        anyhow::bail!("the Agent cannot ask on Linux yet")
    }
}

#[cfg(target_os = "macos")]
mod os {
    use super::*;

    pub async fn signed_in() -> anyhow::Result<Vec<Person>> {
        Ok(tool("who", &[]).await?.lines().filter_map(person).collect())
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
            let uid = tool("id", &["-u", &p.user]).await?;
            let uid = uid.trim();
            let user = format!("#{uid}");
            // Without a desktop osascript fails too, but only after a while.
            tool("launchctl", &["print", &format!("gui/{uid}")]).await?;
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
        for p in people.iter().filter(|p| !p.desktop) {
            let terminal = p.session.split_whitespace().nth(1).context("no terminal")?;
            write_to_terminal(&std::path::Path::new("/dev").join(terminal), text)?;
        }
        Ok(())
    }

    pub async fn ask(person: Person, question: String) -> anyhow::Result<Answer> {
        let uid = tool("id", &["-u", &person.user]).await?;
        let uid = uid.trim();
        let user = format!("#{uid}");
        tool("launchctl", &["print", &format!("gui/{uid}")]).await?;
        // The question is an argument of the script, never part of it.
        #[rustfmt::skip]
        let args = [
            "asuser", uid, "/usr/bin/sudo", "-u", &user, "/usr/bin/osascript",
            "-e", "on run argv",
            "-e", "display dialog (item 1 of argv) with title \"ValenceRMM\" buttons {\"Yes\", \"No\"} default button \"No\" with icon caution giving up after 30",
            "-e", "end run",
            "--", &question,
        ];
        Ok(answer(&tool("launchctl", &args).await?))
    }

    /// The answer in what `display dialog` returns.
    pub(super) fn answer(output: &str) -> Answer {
        match output.trim() {
            "button returned:Yes, gave up:false" => Answer::Yes,
            "button returned:No, gave up:false" => Answer::No,
            _ => Answer::None,
        }
    }
}

#[cfg(windows)]
mod os {
    use super::*;
    use std::ptr::{null_mut, slice_from_raw_parts};
    use windows_sys::Win32::System::RemoteDesktop::*;
    use windows_sys::Win32::UI::WindowsAndMessaging::*;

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
            .filter(|s| [WTSActive, WTSDisconnected, WTSIdle, WTSShadow].contains(&s.State))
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

    pub async fn ask(person: Person, question: String) -> anyhow::Result<Answer> {
        let session: u32 = person.session.parse()?;
        let (tx, rx) = tokio::sync::oneshot::channel();
        // Not `spawn_blocking`: the Agent would wait for the answer before it could stop.
        std::thread::spawn(move || tx.send(ask_and_wait(session, &question)));
        rx.await?
    }

    fn ask_and_wait(session: u32, question: &str) -> anyhow::Result<Answer> {
        let title: Vec<u16> = "ValenceRMM".encode_utf16().collect();
        let text = format!("{question}\n\nOK allows it. Cancel refuses.");
        let text: Vec<u16> = text.encode_utf16().collect();
        let mut answer = 0;
        // It takes the keyboard from whoever is typing. Not Yes and No, where a Y answers; Cancel
        // is the default, so Enter and Space refuse.
        // SAFETY: the lengths are the strings' sizes in bytes; `answer` is valid.
        let ok = unsafe {
            WTSSendMessageW(
                null_mut(),
                session,
                title.as_ptr(),
                size_of_val(&title[..]) as u32,
                text.as_ptr(),
                size_of_val(&text[..]) as u32,
                MB_OKCANCEL | MB_ICONQUESTION | MB_DEFBUTTON2 | MB_SETFOREGROUND | MB_TOPMOST,
                ANSWER_WITHIN.as_secs() as u32,
                &mut answer,
                1,
            )
        };
        anyhow::ensure!(ok != 0, std::io::Error::last_os_error());
        Ok(match answer {
            IDOK => Answer::Yes,
            IDCANCEL => Answer::No,
            _ => Answer::None,
        })
    }
}

#[cfg(test)]
mod tests {
    #[cfg(target_os = "linux")]
    #[test]
    fn people_are_user_sessions_only() {
        let person = |class: &str, kind: &str, state: &str| {
            super::os::person(&format!(
                "Id=3\nName=ann\nType={kind}\nClass={class}\nState={state}\nService=sshd\n"
            ))
            .unwrap()
            .map(|(person, ssh)| {
                assert!(ssh);
                person
            })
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

    #[cfg(target_os = "linux")]
    #[test]
    fn a_process_shows_its_terminal() {
        let on = |device: i32| super::os::terminal(&format!("7 (a) b) S 1 7 7 {device} 7 0"));
        assert_eq!(on(0), None);
        assert_eq!(on(136 << 8 | 3), Some("/dev/pts/3".into()));
        assert_eq!(on(137 << 8 | 44), Some("/dev/pts/300".into()));
    }

    #[cfg(unix)]
    #[test]
    fn a_notice_reaches_a_terminal() {
        use std::io::Read;
        let size = portable_pty::PtySize::default();
        let pty = portable_pty::native_pty_system().openpty(size).unwrap();
        let path = pty.master.tty_name().unwrap();
        super::write_to_terminal(&path, "héllo $(id)").unwrap();
        let mut seen = [0; 64];
        let mut reader = pty.master.try_clone_reader().unwrap();
        let len = reader.read(&mut seen).unwrap();
        assert!(String::from_utf8_lossy(&seen[..len]).contains("héllo $(id)"));
        let missing = std::path::Path::new("/dev/no-such-terminal");
        assert!(super::write_to_terminal(missing, "x").is_err());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn people_are_told_apart_by_terminal() {
        let person = super::os::person;
        assert!(person("ann  console  Dec 25 13:36").unwrap().desktop);
        assert!(!person("ann  ttys001  Dec 25 13:36").unwrap().desktop);
        assert_eq!(person("_mbsetupuser  console  Dec 25 13:36"), None);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn only_the_yes_button_is_a_yes() {
        use super::Answer;
        let answer = super::os::answer;
        assert_eq!(answer("button returned:Yes, gave up:false\n"), Answer::Yes);
        assert_eq!(answer("button returned:No, gave up:false\n"), Answer::No);
        assert_eq!(answer("button returned:, gave up:true\n"), Answer::None);
        assert_eq!(answer(""), Answer::None);
    }

    #[tokio::test(start_paused = true)]
    async fn the_first_answer_decides() {
        use super::{first_answer, Answer};
        use std::time::Duration;
        let after = |answers: &'static [(u64, Option<Answer>)]| {
            let mut asked = tokio::task::JoinSet::new();
            for &(seconds, answer) in answers {
                asked.spawn(async move {
                    tokio::time::sleep(Duration::from_secs(seconds)).await;
                    answer.ok_or_else(|| anyhow::anyhow!("cannot ask"))
                });
            }
            first_answer(asked)
        };
        const YES: Option<Answer> = Some(Answer::Yes);
        const NO: Option<Answer> = Some(Answer::No);
        const NONE: Option<Answer> = Some(Answer::None);
        assert_eq!(after(&[(2, NO), (1, YES)]).await.unwrap(), Answer::Yes);
        assert_eq!(after(&[(1, NO), (2, YES)]).await.unwrap(), Answer::No);
        // Someone who can't be asked, or doesn't answer, leaves it to the others.
        assert_eq!(
            after(&[(0, None), (1, NONE), (2, YES)]).await.unwrap(),
            Answer::Yes
        );
        assert_eq!(after(&[(1, NONE), (2, None)]).await.unwrap(), Answer::None);
        assert!(after(&[(0, None), (1, None)]).await.is_err());
        // Too late.
        assert_eq!(after(&[(31, YES)]).await.unwrap(), Answer::None);
    }

    // Only lists: showing a notice would disturb whoever runs the tests.
    #[cfg(any(windows, target_os = "macos"))]
    #[tokio::test]
    async fn lists_who_is_signed_in() {
        use super::Notices;
        super::System.signed_in().await.unwrap();
    }
}
