//! What a real Windows Server does, seen by signing in to it over loopback with the client in
//! `test/rdp-client`. Run only by CI, which sets up Remote Desktop and the accounts and gives
//! the client's path in `RDP_CLIENT` and the accounts' file in `RDP_CASES`.

use std::io::{BufRead, BufReader, Write};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context};
use serde_json::Value;

use super::{filetime_now, Session, System, Windows};

const WAIT: Duration = Duration::from_secs(150);
const ROUNDS: u32 = 10;
/// Windows lists a session before it has finished signing in, and signs it out if the
/// connection drops then. Only a connection dropped after that leaves it disconnected.
const SIGN_IN_FINISHES: Duration = Duration::from_secs(15);

/// No `Debug`: a password must not reach the log.
struct Case {
    label: String,
    user: String,
    password: String,
    /// Why Windows did not set the password.
    set_error: Option<String>,
}

/// The accounts, the plain control first.
fn cases() -> Vec<Case> {
    let file = std::env::var("RDP_CASES").expect("RDP_CASES");
    let cases: Vec<Value> = serde_json::from_slice(&std::fs::read(file).unwrap()).unwrap();
    let text = |case: &Value, key: &str| case[key].as_str().expect("a case's text").to_owned();
    let cases: Vec<Case> = cases
        .iter()
        .map(|c| Case {
            label: text(c, "label"),
            user: text(c, "user"),
            password: text(c, "password"),
            set_error: c["set_error"].as_str().map(str::to_owned),
        })
        .collect();
    assert_eq!(cases[0].label, "plain");
    assert!(cases[0].set_error.is_none(), "no control account");
    cases
}

/// A signed-in client. Dropping it drops the connection, as the Agent does.
struct Client(Child);

impl Drop for Client {
    fn drop(&mut self) {
        // It may have stopped already.
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// `Ok(Err(_))` when the client stopped without signing in.
fn sign_in(user: &str, password: &str) -> anyhow::Result<Result<Client, ExitStatus>> {
    let client = std::env::var("RDP_CLIENT").context("RDP_CLIENT")?;
    let mut client = Client(
        Command::new(client)
            .arg(user)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?,
    );
    writeln!(client.0.stdin.take().context("stdin")?, "{password}")?;
    let mut stdout = BufReader::new(client.0.stdout.take().context("stdout")?);
    let (said, line) = mpsc::channel();
    thread::spawn(move || {
        let mut line = String::new();
        let read = stdout.read_line(&mut line);
        // Nobody listens after the time limit.
        let _ = said.send(read.map(|_| line));
    });
    let line = line
        .recv_timeout(WAIT)
        .map_err(|_| anyhow!("the client did not sign in within {WAIT:?}"))??;
    if line.trim_end() == "signed in" {
        Ok(Ok(client))
    } else {
        Ok(Err(client.0.wait()?))
    }
}

fn signed_in(user: &str, password: &str) -> anyhow::Result<Client> {
    sign_in(user, password)?
        .map_err(|status| anyhow!("the client stopped without signing in: {status}"))
}

fn sid(user: &str) -> anyhow::Result<String> {
    let account = System.lookup(&format!(r".\{user}"))?;
    Ok(account.context("no such account")?.sid)
}

fn sessions(sid: &str) -> anyhow::Result<Vec<Session>> {
    let mut sessions = System.sessions()?;
    sessions.retain(|s| s.sid.as_deref() == Some(sid));
    Ok(sessions)
}

fn wait_until(
    sid: &str,
    what: &str,
    done: impl Fn(&[Session]) -> bool,
) -> anyhow::Result<Vec<Session>> {
    let start = Instant::now();
    loop {
        let sessions = sessions(sid)?;
        if done(&sessions) {
            return Ok(sessions);
        }
        if start.elapsed() > WAIT {
            let all = System.sessions()?;
            bail!("{what} not seen within {WAIT:?}: {sessions:?}; all sessions: {all:?}");
        }
        thread::sleep(Duration::from_millis(100));
    }
}

/// The account's only session, once it is connected or once it is disconnected.
fn wait_session(sid: &str, connected: bool) -> anyhow::Result<Session> {
    let what = if connected {
        "one connected session"
    } else {
        "one disconnected session"
    };
    let mut sessions = wait_until(sid, what, |s| matches!(s, [s] if s.connected == connected))?;
    Ok(sessions.remove(0))
}

fn sign_out_all(sid: &str) -> anyhow::Result<()> {
    for session in sessions(sid)? {
        System.sign_out(session.id)?;
    }
    wait_until(sid, "no session", <[Session]>::is_empty)?;
    Ok(())
}

fn ms(ticks: i64) -> f64 {
    ticks as f64 / 10_000.0
}

/// What the connections measured, and what was wrong with them.
#[derive(Default)]
struct Measured {
    since_before: Vec<i64>,
    until_after: Vec<i64>,
    faults: Vec<String>,
}

impl Measured {
    fn connection(&mut self, case: &Case, sid: &str, name: &str) -> anyhow::Result<Session> {
        let before = filetime_now();
        let client = signed_in(&case.user, &case.password)?;
        let session = wait_session(sid, true)?;
        let after = filetime_now();
        thread::sleep(SIGN_IN_FINISHES);
        drop(client);

        let since_before = session.connected_at - before;
        let until_after = after - session.connected_at;
        // Windows may list a session before it has set this.
        let signed_in = if session.signed_in == 0 {
            "signed_in = 0".to_owned()
        } else {
            format!(
                "signed_in - connected_at = {:.3} ms",
                ms(session.signed_in - session.connected_at)
            )
        };
        println!(
            "{name}: session {}, connected_at - before = {:.3} ms, after - connected_at = {:.3} ms, \
             {signed_in}",
            session.id,
            ms(since_before),
            ms(until_after)
        );
        self.since_before.push(since_before);
        self.until_after.push(until_after);
        if since_before < 0 || until_after < 0 {
            self.faults
                .push(format!("{name}: connected_at outside the window"));
        }

        wait_session(sid, false)?;
        thread::sleep(Duration::from_secs(5));
        let later = wait_session(sid, false)?;
        if later.signed_in != session.signed_in {
            println!(
                "{name}: signed_in moved by {:.3} ms after Windows first listed the session",
                ms(later.signed_in - session.signed_in)
            );
        }
        if later.connected_at != session.connected_at {
            self.faults.push(format!(
                "{name}: disconnecting moved connected_at by {:.3} ms",
                ms(later.connected_at - session.connected_at)
            ));
        }
        Ok(session)
    }
}

#[test]
#[ignore = "needs Remote Desktop and accounts, which CI sets up"]
fn connection_time() -> anyhow::Result<()> {
    let case = cases().remove(0);
    let sid = sid(&case.user)?;
    let mut measured = Measured::default();
    for round in 1..=ROUNDS {
        sign_out_all(&sid)?;
        let first = measured.connection(&case, &sid, &format!("round {round} sign-in"))?;
        let again = measured.connection(&case, &sid, &format!("round {round} reconnect"))?;
        if (again.id, again.signed_in) != (first.id, first.signed_in) {
            measured.faults.push(format!(
                "round {round}: the reconnect was another session: id {} signed_in {}, then \
                 id {} signed_in {}",
                first.id, first.signed_in, again.id, again.signed_in
            ));
        }
        System.sign_out(again.id)?;
        wait_until(&sid, "no session", <[Session]>::is_empty)?;
    }
    for (name, values) in [
        ("connected_at - before", &measured.since_before),
        ("after - connected_at", &measured.until_after),
    ] {
        println!(
            "{name} over {} connections: minimum {:.3} ms, maximum {:.3} ms",
            values.len(),
            ms(*values.iter().min().context("no values")?),
            ms(*values.iter().max().context("no values")?)
        );
    }
    assert!(measured.faults.is_empty(), "{:#?}", measured.faults);
    Ok(())
}

/// Signs in once and out again.
fn try_password(case: &Case) -> anyhow::Result<()> {
    let sid = sid(&case.user)?;
    sign_out_all(&sid)?;
    let result = signed_in(&case.user, &case.password)
        .and_then(|_client| wait_session(&sid, true).map(drop));
    sign_out_all(&sid)?;
    result
}

/// A wrong password must be refused: the client stops and nobody is signed in.
fn try_wrong_password(case: &Case) -> anyhow::Result<()> {
    let sid = sid(&case.user)?;
    sign_out_all(&sid)?;
    match sign_in(&case.user, &format!("{}x", case.password))? {
        Ok(_) => bail!("Windows accepted it"),
        Err(status) if status.success() => bail!("the client exited with success"),
        Err(_) if !sessions(&sid)?.is_empty() => bail!("a session is listed"),
        Err(_) => Ok(()),
    }
}

#[test]
#[ignore = "needs Remote Desktop and accounts, which CI sets up"]
fn passwords() {
    let cases = cases();
    let mut failed = Vec::new();
    for case in &cases {
        let label = &case.label;
        if let Some(error) = &case.set_error {
            println!("{label}: could not set ({error})");
            // Not a sign-in result, but an untried case must not pass.
            failed.push(label.as_str());
            continue;
        }
        match try_password(case) {
            Ok(()) => println!("{label}: signed in"),
            Err(e) => {
                println!("{label}: FAILED: {e:#}");
                failed.push(label.as_str());
            }
        }
    }
    match try_wrong_password(&cases[0]) {
        Ok(()) => println!("wrong password: refused"),
        Err(e) => {
            println!("wrong password: FAILED: {e:#}");
            failed.push("wrong password");
        }
    }
    assert!(failed.is_empty(), "failed: {failed:?}");
}
