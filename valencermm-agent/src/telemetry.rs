//! Inventory and Samples: collected on timers and sent over the Session.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use sysinfo::{
    CpuRefreshKind, Disks, MemoryRefreshKind, Networks, ProcessRefreshKind, ProcessesToUpdate,
    Product, RefreshKind, System, UpdateKind,
};
use tokio::sync::mpsc;
use tokio::time::{interval, MissedTickBehavior};
use valencermm_proto::agent::v1::{
    agent_message, AgentMessage, CheckUpdatesDone, ListKind, ListTooLarge,
};
use valencermm_proto::common::v1::{
    CpuInfo, DiskInfo, DiskSample, InstalledSoftware, InterfaceSample, Inventory, NetworkInterface,
    OsInfo, PendingUpdates, ProcessInfo, Sample, SoftwareUpdates, SoftwareUpdatesState,
    WingetSetup,
};

/// Measures Samples. Disk and network counters are "since last refresh", so rates are those
/// counters over the time since the previous Sample.
pub struct Sampler {
    system: System,
    disks: Disks,
    networks: Networks,
    last: Instant,
}

impl Sampler {
    pub fn new() -> anyhow::Result<Self> {
        let mut system = System::new()?;
        system.refresh_cpu_usage();
        system.refresh_memory();
        Ok(Self {
            system,
            disks: Disks::new_with_refreshed_list()?,
            networks: Networks::new_with_refreshed_list()?,
            last: Instant::now(),
        })
    }

    pub fn sample(&mut self) -> Sample {
        self.system.refresh_cpu_usage();
        self.system.refresh_memory();
        self.disks.refresh(true);
        self.networks.refresh(true);
        let secs = self.last.elapsed().as_secs_f64().max(0.001);
        self.last = Instant::now();
        let rate = |bytes: u64| (bytes as f64 / secs) as u64;

        let mut disks: Vec<DiskSample> = self
            .disks
            .iter()
            .filter(|d| !d.is_read_only()) // e.g. snap squashfs images
            .map(|d| {
                let usage = d.usage();
                DiskSample {
                    // The mount point, not the device: one device can be mounted twice, and
                    // rollups group by this name.
                    name: d.mount_point().display().to_string(),
                    used_bytes: d.total_space().saturating_sub(d.available_space()),
                    read_bytes_per_sec: rate(usage.read_bytes),
                    write_bytes_per_sec: rate(usage.written_bytes),
                }
            })
            .collect();
        disks.sort_by(|a, b| a.name.cmp(&b.name));
        let mut interfaces: Vec<InterfaceSample> = (&self.networks)
            .into_iter()
            .map(|(name, n)| InterfaceSample {
                name: name.to_string_lossy().into_owned(),
                rx_bytes_per_sec: rate(n.received()),
                tx_bytes_per_sec: rate(n.transmitted()),
                link_speed_bps: n.transmit_link_speed(),
            })
            .collect();
        interfaces.sort_by(|a, b| a.name.cmp(&b.name));

        Sample {
            collected_at: Some(now()),
            cpu_usage_percent: self.system.global_cpu_usage(),
            memory_used_bytes: self.system.used_memory(),
            memory_total_bytes: self.system.total_memory(),
            disks,
            interfaces,
            services: Vec::new(),
        }
    }
}

/// Collects the Inventory and the pending Updates. Slow parts (update checks) run as child
/// processes with a timeout.
pub async fn inventory() -> anyhow::Result<(Inventory, PendingUpdates)> {
    let mut inv = tokio::task::spawn_blocking(static_inventory).await??;
    let (virt_system, virt_role) = virtualization().await;
    if let Some(os) = inv.os.as_mut() {
        os.virt_system = virt_system;
        os.virt_role = virt_role;
    }
    let (status, pending) = crate::updates::check().await;
    inv.updates = Some(status);
    Ok((inv, pending))
}

fn static_inventory() -> anyhow::Result<Inventory> {
    let system = System::new_with_specifics(
        RefreshKind::nothing()
            .with_cpu(CpuRefreshKind::nothing())
            .with_memory(MemoryRefreshKind::nothing().with_ram()),
    )?;
    let cpu = system.cpus().first();
    let (family, model) = cpu_family_model();
    let mut disks: Vec<DiskInfo> = Disks::new_with_refreshed_list()?
        .iter()
        .filter(|d| !d.is_read_only())
        .map(|d| DiskInfo {
            name: d.name().to_string_lossy().into_owned(),
            mount_point: d.mount_point().display().to_string(),
            total_bytes: d.total_space(),
        })
        .collect();
    disks.sort_by(|a, b| a.mount_point.cmp(&b.mount_point));
    let networks = Networks::new_with_refreshed_list()?;
    let mut interfaces: Vec<NetworkInterface> = (&networks)
        .into_iter()
        .map(|(name, n)| {
            let mut ipv4: Vec<String> = Vec::new();
            let mut ipv6: Vec<String> = Vec::new();
            for ip in n.ip_networks() {
                let s = ip.addr.to_string();
                if ip.addr.is_ipv4() {
                    ipv4.push(s)
                } else {
                    ipv6.push(s)
                }
            }
            ipv4.sort();
            ipv6.sort();
            NetworkInterface {
                name: name.to_string_lossy().into_owned(),
                link_speed_bps: n.transmit_link_speed(),
                ipv4,
                ipv6,
            }
        })
        .collect();
    interfaces.sort_by(|a, b| a.name.cmp(&b.name));

    Ok(Inventory {
        collected_at: Some(now()),
        hostname: System::host_name().unwrap_or_default(),
        system_uuid: Product::uuid().unwrap_or_default(),
        timezone: iana_time_zone::get_timezone().unwrap_or_default(),
        os: Some(OsInfo {
            name: System::long_os_version()
                .or_else(|_| System::name())
                .unwrap_or_default(),
            family: std::env::consts::OS.into(),
            version: System::os_version().unwrap_or_default(),
            virt_system: None,
            virt_role: None,
        }),
        cpu: Some(CpuInfo {
            brand: cpu.map(|c| c.brand().trim().to_owned()).unwrap_or_default(),
            vendor: cpu.map(|c| c.vendor_id().to_owned()).unwrap_or_default(),
            family,
            model,
            core_count: System::physical_core_count().unwrap_or(0) as u32,
            thread_count: system.cpus().len() as u32,
        }),
        memory_total_bytes: system.total_memory(),
        disks,
        interfaces,
        updates: None,
        agent_version: env!("CARGO_PKG_VERSION").into(),
    })
}

/// Numeric CPU family and model, which only x86 CPUID provides.
fn cpu_family_model() -> (Option<u32>, Option<u32>) {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    if let Some(f) = raw_cpuid::CpuId::new().get_feature_info() {
        return (Some(f.family_id().into()), Some(f.model_id().into()));
    }
    (None, None)
}

/// (virtualization system, role). "none" means bare metal; absent means unknown.
async fn virtualization() -> (Option<String>, Option<String>) {
    #[cfg(target_os = "linux")]
    {
        // Prints the technology ("kvm", "docker", …) or "none"; exits non-zero for "none".
        use crate::system_tool::system_tool;
        let out = tokio::process::Command::new(system_tool("systemd-detect-virt"))
            .output()
            .await;
        if let Ok(out) = out {
            let v = String::from_utf8_lossy(&out.stdout).trim().to_owned();
            if !v.is_empty() {
                let role = (v != "none").then(|| "guest".to_owned());
                return (Some(v), role);
            }
        }
    }
    #[cfg(target_os = "macos")]
    {
        use crate::system_tool::system_tool;
        let out = tokio::process::Command::new(system_tool("sysctl"))
            .args(["-n", "kern.hv_vmm_present"])
            .output()
            .await;
        if let Ok(out) = out {
            match String::from_utf8_lossy(&out.stdout).trim() {
                "1" => return (Some("vm".into()), Some("guest".into())),
                "0" => return (Some("none".into()), None),
                _ => {}
            }
        }
    }
    // shortcut: Windows virtualization detection (WMI HypervisorPresent) is not implemented;
    // it stays unknown there.
    (None, None)
}

/// The current process list. CPU and disk rates need two readings, so this takes ~0.5s.
pub fn process_list() -> Vec<ProcessInfo> {
    const WINDOW: Duration = Duration::from_millis(500);
    let Ok(mut system) = System::new() else {
        return Vec::new();
    };
    // `refresh_processes` leaves `cmd` unloaded, so ask for the same kinds plus the command line.
    let kind = ProcessRefreshKind::nothing()
        .with_memory()
        .with_cpu()
        .with_disk_usage()
        .with_exe(UpdateKind::OnlyIfNotSet)
        .with_tasks()
        .with_cmd(UpdateKind::OnlyIfNotSet);
    system.refresh_processes_specifics(ProcessesToUpdate::All, true, kind);
    std::thread::sleep(WINDOW);
    system.refresh_processes_specifics(ProcessesToUpdate::All, true, kind);
    let per_sec = |bytes: u64| (bytes as f64 / WINDOW.as_secs_f64()) as u64;
    let mut list: Vec<ProcessInfo> = system
        .processes()
        .values()
        .map(|p| {
            let disk = p.disk_usage();
            ProcessInfo {
                pid: p.pid().as_u32(),
                ppid: p.parent().map(|pid| pid.as_u32()),
                name: p.name().to_string_lossy().into_owned(),
                state: p.status().to_string(),
                memory_bytes: p.memory(),
                cpu_usage_percent: p.cpu_usage(),
                disk_read_bytes_per_sec: per_sec(disk.read_bytes),
                disk_write_bytes_per_sec: per_sec(disk.written_bytes),
                command_line: p
                    .cmd()
                    .iter()
                    .map(|a| a.to_string_lossy().into_owned())
                    .collect(),
            }
        })
        .collect();
    list.sort_by_key(|p| p.pid);
    list
}

/// Sends a Sample every `every`, with the state of the `watched` services, until the Session closes.
pub async fn send_samples(tx: mpsc::Sender<AgentMessage>, every: Duration, watched: Vec<String>) {
    let Ok(mut sampler) = tokio::task::spawn_blocking(Sampler::new)
        .await
        .map_err(drop)
        .and_then(|r| r.map_err(|e| eprintln!("cannot measure Samples: {e:#}")))
    else {
        return;
    };
    let mut tick = interval(every);
    tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    tick.tick().await; // Rates need a full interval since the Sampler's first refresh.
    loop {
        tick.tick().await;
        let Ok((mut sample, back)) = tokio::task::spawn_blocking(move || {
            let s = sampler.sample();
            (s, sampler)
        })
        .await
        else {
            return;
        };
        sampler = back;
        sample.services = crate::services::states(&watched).await;
        if tx
            .send(message(agent_message::Message::Sample(sample)))
            .await
            .is_err()
        {
            return; // Session closed.
        }
    }
}

/// The most one encoded software or Update list may be. The Server ends the Session on a message
/// over 4 MiB.
const MAX_LIST_BYTES: usize = 1 << 20;

fn fits(list: &impl prost::Message) -> bool {
    list.encoded_len() <= MAX_LIST_BYTES
}

/// Whether `list` is small enough to send; logs the ones that are not.
pub(crate) fn within_limit(name: &str, list: &impl prost::Message) -> bool {
    let fits = fits(list);
    if !fits {
        let bytes = list.encoded_len();
        eprintln!("not sending the {name} list: {bytes} bytes, over the limit of {MAX_LIST_BYTES}");
    }
    fits
}

/// What was last sent of one list in this Session.
#[derive(Default)]
enum Sent<T> {
    #[default]
    Nothing,
    /// A list, or a failed check, without its time.
    List(T),
    /// With winget's setup as it was reported: a change to it is reported again.
    TooLarge(Option<WingetSetup>),
}

type Last<T> = Arc<tokio::sync::Mutex<Sent<T>>>;

/// Sends `list`, unless `key` (the list without its time) is what was sent last. A list over the
/// limit is not sent: the Server is told instead, with `winget`, and not again until a list has
/// gone out or `winget` changes.
/// `always` sends either way. The lock is held across the send. False once the Session is closed.
async fn send_list<T: prost::Message + PartialEq>(
    tx: &mpsc::Sender<AgentMessage>,
    last: &Last<T>,
    (kind, name): (ListKind, &str),
    list: T,
    (key, winget): (T, Option<WingetSetup>),
    wrap: fn(T) -> agent_message::Message,
    always: bool,
) -> bool {
    let mut last = last.lock().await;
    let (m, sent) = if within_limit(name, &list) {
        if !always && matches!(&*last, Sent::List(l) if *l == key) {
            return true;
        }
        (wrap(list), Sent::List(key))
    } else {
        if !always && matches!(&*last, Sent::TooLarge(w) if *w == winget) {
            return true;
        }
        let too_large = ListTooLarge {
            list: kind.into(),
            bytes: list.encoded_len() as u64,
            winget: winget.clone(),
        };
        (
            agent_message::Message::ListTooLarge(too_large),
            Sent::TooLarge(winget),
        )
    };
    if tx.send(message(m)).await.is_err() {
        return false;
    }
    *last = sent;
    true
}

/// The pending Updates, installed software and Software updates last sent in this Session, shared
/// by every path that sends them, so that each sends only what changed. A winget or Homebrew that
/// is not available is therefore sent once.
#[derive(Clone, Default)]
pub struct ListsSent {
    pending: Last<PendingUpdates>,
    software: Last<InstalledSoftware>,
    updates: Last<SoftwareUpdates>,
    /// The Agent's state folder, where the Homebrew check keeps when it last updated.
    state_dir: Arc<PathBuf>,
}

impl ListsSent {
    pub fn new(state_dir: &Path) -> Self {
        Self {
            state_dir: Arc::new(state_dir.to_path_buf()),
            ..Default::default()
        }
    }

    /// Sends the pending Updates if they changed, or whatever they are when `always`.
    async fn pending(
        &self,
        tx: &mpsc::Sender<AgentMessage>,
        list: PendingUpdates,
        always: bool,
    ) -> bool {
        send_list(
            tx,
            &self.pending,
            (ListKind::PendingUpdates, "pending Updates"),
            list.clone(),
            (list, None),
            agent_message::Message::PendingUpdates,
            always,
        )
        .await
    }

    /// Sends the installed software if it changed, or whatever it is when `always`. An unknown
    /// list is not sent.
    pub(crate) async fn software(
        &self,
        tx: &mpsc::Sender<AgentMessage>,
        list: InstalledSoftware,
        always: bool,
    ) -> bool {
        if !list.known {
            return true;
        }
        let key = InstalledSoftware {
            collected_at: None,
            ..list.clone()
        };
        send_list(
            tx,
            &self.software,
            (ListKind::InstalledSoftware, "Installed software"),
            list,
            (key, None),
            agent_message::Message::InstalledSoftware,
            always,
        )
        .await
    }

    /// The Software updates from winget or Homebrew; None off Windows and macOS, and when the
    /// check failed.
    async fn check(&self) -> Option<SoftwareUpdates> {
        if cfg!(windows) {
            crate::winget::check().await
        } else if cfg!(target_os = "macos") {
            crate::brew::check(&self.state_dir).await
        } else {
            None
        }
    }

    /// Checks and sends the result if it changed. False once the Session is closed.
    async fn report(&self, tx: &mpsc::Sender<AgentMessage>) -> bool {
        self.send(tx, self.check().await).await
    }

    /// Forgets the Software updates sent last, so the next check is sent whatever it finds. For
    /// reports that reach the Server by another path.
    pub async fn clear(&self) {
        *self.updates.lock().await = Sent::Nothing;
    }

    /// Sends `checked` if it changed. No report (None) sends nothing and keeps the last state.
    async fn send(
        &self,
        tx: &mpsc::Sender<AgentMessage>,
        checked: Option<SoftwareUpdates>,
    ) -> bool {
        let Some(updates) = checked else {
            return true;
        };
        let key = SoftwareUpdates {
            collected_at: None,
            ..updates.clone()
        };
        let winget = updates.winget.clone();
        send_list(
            tx,
            &self.updates,
            (ListKind::SoftwareUpdates, "Software updates"),
            updates,
            (key, winget),
            agent_message::Message::SoftwareUpdates,
            false,
        )
        .await
    }
}

/// Checks the Required applications and sends the result, if there is one. False once the
/// Session is closed.
async fn report_required(tx: &mpsc::Sender<AgentMessage>, ids: &[String]) -> bool {
    match crate::required_applications::check(ids).await {
        Some(report) => tx
            .send(message(agent_message::Message::RequiredApplications(
                report,
            )))
            .await
            .is_ok(),
        None => true,
    }
}

/// Sends the Inventory now, then every `every` if it changed (ignoring `collected_at`).
/// The pending Updates and the installed software go in their own messages, also only when
/// they changed; an unknown software list is not sent. On Windows and macOS the Software updates
/// too, and on Windows the Required applications' state every time.
pub async fn send_inventory(
    tx: mpsc::Sender<AgentMessage>,
    every: Duration,
    lists: ListsSent,
    required: Arc<[String]>,
) {
    let mut last: Option<Inventory> = None;
    let mut tick = interval(every);
    tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        let (inv, pending) = match inventory().await {
            Ok(collected) => collected,
            Err(e) => {
                eprintln!("cannot collect Inventory: {e:#}");
                continue;
            }
        };
        if !last
            .as_ref()
            .is_some_and(|prev| same_apart_from_time(prev, &inv))
        {
            let m = message(agent_message::Message::Inventory(inv.clone()));
            if tx.send(m).await.is_err() {
                return; // Session closed.
            }
            last = Some(inv);
        }
        if !lists.pending(&tx, pending, false).await {
            return; // Session closed.
        }
        let software = crate::software::collect().await;
        if !lists.software(&tx, software, false).await
            || !lists.report(&tx).await
            || !report_required(&tx, &required).await
        {
            return; // Session closed.
        }
    }
}

/// Check now: refreshes metadata, re-checks, and sends Inventory and PendingUpdates if the
/// check worked, re-checks the Software updates, then sends Done, then the Required
/// applications. Sent in this order on one Session, so the Server has stored the lists before it
/// sees Done. On macOS, which has no pending Updates, it works if Homebrew gave a list, and the
/// Inventory is sent without them.
pub async fn check_updates(
    tx: mpsc::Sender<AgentMessage>,
    request_id: String,
    lists: ListsSent,
    required: Arc<[String]>,
) {
    crate::updates::refresh().await;
    let macos = cfg!(target_os = "macos");
    // Checked first there, as it decides whether this worked.
    let homebrew = if macos { lists.check().await } else { None };
    let ok = match inventory().await {
        Ok((inv, _)) if macos => {
            // A list too large to send counts as a failed check.
            homebrew_listed(homebrew.as_ref())
                && homebrew.as_ref().is_some_and(fits)
                && tx
                    .send(message(agent_message::Message::Inventory(inv)))
                    .await
                    .is_ok()
        }
        Ok((inv, pending)) if pending.known => {
            // A list too large to send is only reported, without the Inventory.
            let fits = fits(&pending);
            if fits {
                let _ = tx
                    .send(message(agent_message::Message::Inventory(inv)))
                    .await;
            }
            lists.pending(&tx, pending, true).await && fits
        }
        Ok(_) => false,
        Err(e) => {
            eprintln!("cannot collect Inventory: {e:#}");
            false
        }
    };
    if macos {
        lists.send(&tx, homebrew).await;
    } else {
        lists.report(&tx).await;
    }
    let done = CheckUpdatesDone { request_id, ok };
    let _ = tx
        .send(message(agent_message::Message::CheckUpdatesDone(done)))
        .await;
    // After Done, so a slow check can't hold up the Server's Check now wait.
    report_required(&tx, &required).await;
}

/// Whether Check now worked on macOS: Homebrew is there and gave a list.
fn homebrew_listed(checked: Option<&SoftwareUpdates>) -> bool {
    checked.is_some_and(|u| u.state() == SoftwareUpdatesState::Known)
}

fn same_apart_from_time(a: &Inventory, b: &Inventory) -> bool {
    Inventory {
        collected_at: None,
        ..a.clone()
    } == Inventory {
        collected_at: None,
        ..b.clone()
    }
}

fn now() -> prost_types::Timestamp {
    prost_types::Timestamp::from(SystemTime::now())
}

fn message(m: agent_message::Message) -> AgentMessage {
    AgentMessage { message: Some(m) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::send_software_install_outcomes;
    use crate::software_install::SoftwareInstaller;
    use prost::Message as _;
    use valencermm_proto::common::v1::SoftwareInstallOutcome;
    use valencermm_proto::common::v1::{
        InstalledSoftware, PendingUpdate, SoftwareItem, SoftwareUpdate,
    };

    #[test]
    fn sampler_measures_this_machine() {
        let mut sampler = Sampler::new().unwrap();
        std::thread::sleep(Duration::from_millis(250));
        let s = sampler.sample();
        assert!(s.memory_total_bytes > 0);
        assert!(s.memory_used_bytes <= s.memory_total_bytes);
        assert!((0.0..=100.0).contains(&s.cpu_usage_percent));
        assert!(s.collected_at.is_some());
    }

    #[test]
    fn process_list_includes_command_lines() {
        let me = std::process::id();
        let list = process_list();
        let this = list.iter().find(|p| p.pid == me).unwrap();
        assert!(!this.command_line.is_empty());
    }

    // The static part only: the update check goes over the network and has its own tests.
    #[test]
    fn inventory_describes_this_machine() {
        let inv = static_inventory().unwrap();
        assert!(!inv.hostname.is_empty());
        let os = inv.os.unwrap();
        assert_eq!(os.family, std::env::consts::OS);
        let cpu = inv.cpu.unwrap();
        assert!(cpu.thread_count >= 1);
        assert!(inv.memory_total_bytes > 0);
    }

    fn updates(state: SoftwareUpdatesState, ids: &[&str], secs: i64) -> SoftwareUpdates {
        SoftwareUpdates {
            state: state as i32,
            items: ids
                .iter()
                .map(|id| SoftwareUpdate {
                    id: id.to_string(),
                    ..Default::default()
                })
                .collect(),
            winget: None,
            collected_at: Some(prost_types::Timestamp {
                seconds: secs,
                nanos: 0,
            }),
        }
    }

    #[test]
    fn check_now_on_macos_works_only_with_a_homebrew_list() {
        use SoftwareUpdatesState::{Known, NotAvailable};
        assert!(homebrew_listed(Some(&updates(Known, &[], 1))));
        assert!(!homebrew_listed(Some(&updates(NotAvailable, &[], 1))));
        assert!(!homebrew_listed(None));
    }

    #[test]
    fn a_list_is_sent_up_to_exactly_the_limit() {
        fn check<M: prost::Message>(list: impl Fn(String) -> M) {
            // Near the limit the length prefixes are as long as they will get.
            let near = MAX_LIST_BYTES - 100;
            let overhead = list("x".repeat(near)).encoded_len() - near;
            for (bytes, fits) in [(MAX_LIST_BYTES, true), (MAX_LIST_BYTES + 1, false)] {
                let list = list("x".repeat(bytes - overhead));
                assert_eq!(list.encoded_len(), bytes);
                assert_eq!(within_limit("test", &list), fits);
            }
        }
        check(|name| PendingUpdates {
            updates: vec![PendingUpdate {
                title: name,
                ..Default::default()
            }],
            ..Default::default()
        });
        check(|name| InstalledSoftware {
            items: vec![SoftwareItem {
                name,
                ..Default::default()
            }],
            ..Default::default()
        });
        check(|name| updates(SoftwareUpdatesState::Known, &[&name], 1));
    }

    #[tokio::test]
    async fn the_list_after_a_too_large_one_is_sent_though_it_was_sent_before() {
        use SoftwareUpdatesState::Known;
        let (tx, mut rx) = mpsc::channel(10);
        let sent = ListsSent::default();
        let a = updates(Known, &["a"], 1);
        let big = updates(Known, &[&"x".repeat(MAX_LIST_BYTES)], 2);
        for checked in [a.clone(), big, a, updates(Known, &["b"], 3)] {
            assert!(sent.send(&tx, Some(checked)).await);
        }
        drop(tx);
        let mut got = Vec::new();
        while let Some(m) = rx.recv().await {
            match m.message {
                Some(agent_message::Message::SoftwareUpdates(u)) => {
                    got.push(u.items[0].id.clone());
                }
                Some(agent_message::Message::ListTooLarge(_)) => got.push("too large".into()),
                other => panic!("unexpected {other:?}"),
            }
        }
        assert_eq!(got, ["a", "too large", "a", "b"]);
    }

    /// What was sent, by list: the text of its one entry, or the size of a too-large report.
    fn drain(rx: &mut mpsc::Receiver<AgentMessage>) -> Vec<(ListKind, String)> {
        std::iter::from_fn(|| rx.try_recv().ok())
            .map(|m| match m.message.unwrap() {
                agent_message::Message::PendingUpdates(l) => {
                    (ListKind::PendingUpdates, l.updates[0].title.clone())
                }
                agent_message::Message::InstalledSoftware(l) => {
                    (ListKind::InstalledSoftware, l.items[0].name.clone())
                }
                agent_message::Message::SoftwareUpdates(l) => {
                    (ListKind::SoftwareUpdates, l.items[0].id.clone())
                }
                agent_message::Message::ListTooLarge(t) => (t.list(), t.bytes.to_string()),
                other => panic!("unexpected {other:?}"),
            })
            .collect()
    }

    fn pending(title: &str) -> PendingUpdates {
        PendingUpdates {
            known: true,
            updates: vec![PendingUpdate {
                title: title.into(),
                ..Default::default()
            }],
            ..Default::default()
        }
    }

    fn software(name: &str, secs: i64) -> InstalledSoftware {
        InstalledSoftware {
            known: true,
            items: vec![SoftwareItem {
                name: name.into(),
                ..Default::default()
            }],
            collected_at: Some(prost_types::Timestamp {
                seconds: secs,
                nanos: 0,
            }),
        }
    }

    // `always` false is the regular check; true is Check now and a Software install.
    #[tokio::test]
    async fn a_too_large_list_is_reported_once_and_the_list_after_it_is_sent() {
        let (tx, mut rx) = mpsc::channel(16);
        let sent = ListsSent::default();
        let big = "x".repeat(MAX_LIST_BYTES);
        let bigger = "x".repeat(MAX_LIST_BYTES + 1);
        for name in ["a", &big, &bigger, "a"] {
            assert!(sent.pending(&tx, pending(name), false).await);
        }
        for (name, secs) in [("a", 1), (&big, 2), (&bigger, 3), ("a", 4), ("a", 5)] {
            assert!(sent.software(&tx, software(name, secs), false).await);
        }
        for name in ["a", &big, &bigger, "a"] {
            let checked = updates(SoftwareUpdatesState::Known, &[name], 1);
            assert!(sent.send(&tx, Some(checked)).await);
        }

        let want = |kind, size: usize| {
            [
                (kind, "a".into()),
                (kind, size.to_string()),
                (kind, "a".into()),
            ]
        };
        assert_eq!(
            drain(&mut rx),
            [
                want(ListKind::PendingUpdates, pending(&big).encoded_len()),
                want(ListKind::InstalledSoftware, software(&big, 2).encoded_len()),
                want(
                    ListKind::SoftwareUpdates,
                    updates(SoftwareUpdatesState::Known, &[&big], 1).encoded_len()
                ),
            ]
            .concat()
        );
    }

    #[tokio::test]
    async fn the_regular_check_sees_what_other_paths_sent() {
        let (tx, mut rx) = mpsc::channel(16);
        let sent = ListsSent::default();
        let big = "x".repeat(MAX_LIST_BYTES);
        for (name, always) in [("a", false), (big.as_str(), true), ("a", false)] {
            assert!(sent.pending(&tx, pending(name), always).await);
            assert!(sent.software(&tx, software(name, 1), always).await);
        }
        for (name, always) in [(big.as_str(), false), ("a", true), (big.as_str(), false)] {
            assert!(sent.pending(&tx, pending(name), always).await);
            assert!(sent.software(&tx, software(name, 1), always).await);
        }
        // Another path always sends, even what was sent last.
        for name in [big.as_str(), "a", "a"] {
            assert!(sent.pending(&tx, pending(name), true).await);
        }
        let got: Vec<_> = drain(&mut rx)
            .into_iter()
            .map(|(_, text)| if text == "a" { "a" } else { "big" })
            .collect();
        let twice =
            |texts: &[&'static str]| texts.iter().flat_map(|t| [*t, *t]).collect::<Vec<_>>();
        let mut expected = twice(&["a", "big", "a", "big", "a", "big"]);
        expected.extend(["big", "a", "a"]);
        assert_eq!(got, expected);
    }

    #[tokio::test]
    async fn a_too_large_report_carries_wingets_setup_and_is_repeated_when_it_changes() {
        let (tx, mut rx) = mpsc::channel(8);
        let sent = ListsSent::default();
        let big = |version: &str| SoftwareUpdates {
            winget: Some(WingetSetup {
                version: version.into(),
                ..Default::default()
            }),
            ..updates(
                SoftwareUpdatesState::Known,
                &[&"x".repeat(MAX_LIST_BYTES)],
                1,
            )
        };
        for version in ["1.0", "1.0", "1.1"] {
            assert!(sent.send(&tx, Some(big(version))).await);
        }
        let got: Vec<_> = std::iter::from_fn(|| rx.try_recv().ok())
            .map(|m| match m.message.unwrap() {
                agent_message::Message::ListTooLarge(t) => t.winget.unwrap().version,
                other => panic!("unexpected {other:?}"),
            })
            .collect();
        assert_eq!(got, ["1.0", "1.1"]);
    }

    #[tokio::test]
    async fn a_failed_check_between_two_too_large_lists_reports_the_second() {
        let (tx, mut rx) = mpsc::channel(8);
        let sent = ListsSent::default();
        let big = updates(
            SoftwareUpdatesState::Known,
            &[&"x".repeat(MAX_LIST_BYTES)],
            1,
        );
        let failed = SoftwareUpdates {
            winget: Some(WingetSetup {
                check_failed: true,
                ..Default::default()
            }),
            ..updates(SoftwareUpdatesState::Unspecified, &[], 2)
        };
        for report in [&big, &failed, &big] {
            assert!(sent.send(&tx, Some(report.clone())).await);
        }
        assert_eq!(std::iter::from_fn(|| rx.try_recv().ok()).count(), 3);
    }

    #[tokio::test]
    async fn a_failed_check_is_sent_once_and_the_same_list_again_after_it() {
        let (tx, mut rx) = mpsc::channel(8);
        let sent = ListsSent::default();
        let good = updates(SoftwareUpdatesState::Known, &["A"], 1);
        let failed = SoftwareUpdates {
            winget: Some(WingetSetup {
                check_failed: true,
                ..Default::default()
            }),
            ..updates(SoftwareUpdatesState::Unspecified, &[], 2)
        };
        for report in [&good, &failed, &failed, &good] {
            assert!(sent.send(&tx, Some(report.clone())).await);
        }
        assert_eq!(std::iter::from_fn(|| rx.try_recv().ok()).count(), 3);

        // An Install outcome carried another report, so the Server may no longer have this one.
        sent.clear().await;
        assert!(sent.send(&tx, Some(good)).await);
        assert_eq!(std::iter::from_fn(|| rx.try_recv().ok()).count(), 1);
    }

    #[tokio::test]
    async fn an_oversized_list_neither_hides_nor_repeats_what_follows_a_failed_check() {
        use SoftwareUpdatesState::{Known, Unspecified};
        let (tx, mut rx) = mpsc::channel(10);
        let sent = ListsSent::default();
        let good = updates(Known, &["a"], 1);
        let failed = SoftwareUpdates {
            winget: Some(WingetSetup {
                check_failed: true,
                ..Default::default()
            }),
            ..updates(Unspecified, &[], 2)
        };
        let big = updates(Known, &[&"x".repeat(MAX_LIST_BYTES)], 3);
        // The oversized list is only reported, and the good list after it is sent again.
        for checked in [&good, &failed, &big, &good] {
            assert!(sent.send(&tx, Some(checked.clone())).await);
        }

        const ID: &str = "018f0000-0000-7000-8000-000000000001";
        // An Install outcome loses its oversized updates and carries their size instead.
        let dir = tempfile::tempdir().unwrap();
        let task = dir.path().join(format!("software-install-{ID}"));
        std::fs::create_dir(&task).unwrap();
        let outcome = SoftwareInstallOutcome {
            id: ID.into(),
            updates: Some(big.clone()),
            ..Default::default()
        };
        std::fs::write(task.join("outcome.bin"), outcome.encode_to_vec()).unwrap();
        let installer = SoftwareInstaller::new(dir.path());
        installer.first_report(ID); // Skips collecting the Installed software.
        send_software_install_outcomes(&tx, &installer, &sent)
            .await
            .unwrap();
        assert!(sent.send(&tx, Some(good)).await);

        let got: Vec<_> = std::iter::from_fn(|| rx.try_recv().ok())
            .map(|m| match m.message.unwrap() {
                agent_message::Message::SoftwareUpdates(u) => u.state().as_str_name(),
                agent_message::Message::SoftwareInstallOutcome(o) => {
                    assert!(o.updates.is_none());
                    assert_eq!(o.updates_too_large_bytes, Some(big.encoded_len() as u64));
                    "outcome"
                }
                agent_message::Message::ListTooLarge(_) => "too large",
                other => panic!("unexpected {other:?}"),
            })
            .collect();
        let known = Known.as_str_name();
        let failed = Unspecified.as_str_name();
        assert_eq!(got, [known, failed, "too large", known, "outcome", known]);
    }

    #[tokio::test]
    async fn software_updates_are_sent_only_when_they_change() {
        use SoftwareUpdatesState::{Known, NotAvailable};
        let (tx, mut rx) = mpsc::channel(10);
        let sent = ListsSent::default();
        let count = |rx: &mut mpsc::Receiver<AgentMessage>| {
            std::iter::from_fn(|| rx.try_recv().ok()).count()
        };

        assert!(sent.send(&tx, Some(updates(Known, &["A"], 1))).await);
        assert_eq!(count(&mut rx), 1);
        // Unchanged apart from the time.
        sent.send(&tx, Some(updates(Known, &["A"], 2))).await;
        assert_eq!(count(&mut rx), 0);
        // A failed check sends nothing and keeps the state: the same list is still unchanged.
        sent.send(&tx, None).await;
        sent.send(&tx, Some(updates(Known, &["A"], 3))).await;
        assert_eq!(count(&mut rx), 0);
        sent.send(&tx, Some(updates(Known, &["A", "B"], 4))).await;
        assert_eq!(count(&mut rx), 1);

        // Not available is sent once per Session.
        let sent = ListsSent::default();
        sent.send(&tx, Some(updates(NotAvailable, &[], 5))).await;
        sent.send(&tx, Some(updates(NotAvailable, &[], 6))).await;
        assert_eq!(count(&mut rx), 1);

        drop(rx);
        assert!(!sent.send(&tx, Some(updates(Known, &["A"], 7))).await);
    }

    #[test]
    fn unchanged_inventory_is_detected_despite_new_timestamp() {
        let a = Inventory {
            hostname: "h".into(),
            collected_at: Some(now()),
            ..Default::default()
        };
        let mut b = a.clone();
        b.collected_at = Some(prost_types::Timestamp {
            seconds: 1,
            nanos: 0,
        });
        assert!(same_apart_from_time(&a, &b));
        b.hostname = "other".into();
        assert!(!same_apart_from_time(&a, &b));
    }
}
