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
use valencermm_proto::agent::v1::{agent_message, AgentMessage, CheckUpdatesDone};
use valencermm_proto::common::v1::{
    CpuInfo, DiskInfo, DiskSample, InterfaceSample, Inventory, NetworkInterface, OsInfo,
    PendingUpdates, ProcessInfo, Sample, SoftwareItem, SoftwareUpdates, SoftwareUpdatesState,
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

/// Whether `list` is small enough to send; logs the ones that are not.
pub(crate) fn within_limit(name: &str, list: &impl prost::Message) -> bool {
    let bytes = list.encoded_len();
    let fits = bytes <= MAX_LIST_BYTES;
    if !fits {
        eprintln!("not sending the {name} list: {bytes} bytes, over the limit of {MAX_LIST_BYTES}");
    }
    fits
}

/// The Software updates last sent in this Session, shared by the timer and Check now, so that
/// each sends only what changed. A winget or Homebrew that is not available is therefore sent
/// once.
#[derive(Clone, Default)]
pub struct SoftwareUpdatesSent {
    last: Arc<tokio::sync::Mutex<Option<SoftwareUpdates>>>,
    /// The Agent's state folder, where the Homebrew check keeps when it last updated.
    state_dir: Arc<PathBuf>,
}

impl SoftwareUpdatesSent {
    pub fn new(state_dir: &Path) -> Self {
        Self {
            state_dir: Arc::new(state_dir.to_path_buf()),
            ..Default::default()
        }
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

    /// Forgets what was sent last, so the next check is sent whatever it finds. For reports
    /// that reach the Server by another path.
    pub async fn clear(&self) {
        *self.last.lock().await = None;
    }

    /// Sends `checked` unless it equals (ignoring `collected_at`) what was sent last. No
    /// report (None) sends nothing and keeps the last state.
    async fn send(
        &self,
        tx: &mpsc::Sender<AgentMessage>,
        checked: Option<SoftwareUpdates>,
    ) -> bool {
        let Some(updates) = checked else {
            return true;
        };
        let strip = |u: &SoftwareUpdates| SoftwareUpdates {
            collected_at: None,
            ..u.clone()
        };
        let mut last = self.last.lock().await;
        if last.as_ref().map(strip) == Some(strip(&updates))
            || !within_limit("Software updates", &updates)
        {
            return true;
        }
        let m = message(agent_message::Message::SoftwareUpdates(updates.clone()));
        if tx.send(m).await.is_err() {
            return false;
        }
        *last = Some(updates);
        true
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
    updates: SoftwareUpdatesSent,
    required: Arc<[String]>,
) {
    let mut last: Option<Inventory> = None;
    let mut last_pending: Option<PendingUpdates> = None;
    let mut last_software: Option<Vec<SoftwareItem>> = None;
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
        if last_pending.as_ref() != Some(&pending) && within_limit("pending Updates", &pending) {
            let m = message(agent_message::Message::PendingUpdates(pending.clone()));
            if tx.send(m).await.is_err() {
                return; // Session closed.
            }
            last_pending = Some(pending);
        }
        let software = crate::software::collect().await;
        if software.known
            && last_software.as_ref() != Some(&software.items)
            && within_limit("Installed software", &software)
        {
            let items = software.items.clone();
            let m = message(agent_message::Message::InstalledSoftware(software));
            if tx.send(m).await.is_err() {
                return; // Session closed.
            }
            last_software = Some(items);
        }
        if !updates.report(&tx).await || !report_required(&tx, &required).await {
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
    updates: SoftwareUpdatesSent,
    required: Arc<[String]>,
) {
    crate::updates::refresh().await;
    let macos = cfg!(target_os = "macos");
    // Checked first there, as it decides whether this worked.
    // A list too large to send counts as a failed check.
    let homebrew = if macos {
        let checked = updates.check().await;
        checked.filter(|u| within_limit("Software updates", u))
    } else {
        None
    };
    let ok = match inventory().await {
        Ok((inv, _)) if macos => {
            homebrew_listed(homebrew.as_ref())
                && tx
                    .send(message(agent_message::Message::Inventory(inv)))
                    .await
                    .is_ok()
        }
        Ok((inv, pending)) if pending.known && within_limit("pending Updates", &pending) => {
            let _ = tx
                .send(message(agent_message::Message::Inventory(inv)))
                .await;
            let m = message(agent_message::Message::PendingUpdates(pending));
            tx.send(m).await.is_ok()
        }
        Ok(_) => false,
        Err(e) => {
            eprintln!("cannot collect Inventory: {e:#}");
            false
        }
    };
    if macos {
        updates.send(&tx, homebrew).await;
    } else {
        updates.report(&tx).await;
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
        InstalledSoftware, PendingUpdate, SoftwareUpdate, WingetSetup,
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
    async fn an_oversized_software_updates_list_is_not_remembered() {
        use SoftwareUpdatesState::Known;
        let (tx, mut rx) = mpsc::channel(10);
        let sent = SoftwareUpdatesSent::default();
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
                other => panic!("unexpected {other:?}"),
            }
        }
        assert_eq!(got, ["a", "b"]);
    }

    #[tokio::test]
    async fn a_failed_check_is_sent_once_and_the_same_list_again_after_it() {
        let (tx, mut rx) = mpsc::channel(8);
        let sent = SoftwareUpdatesSent::default();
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
        let sent = SoftwareUpdatesSent::default();
        let good = updates(Known, &["a"], 1);
        let failed = SoftwareUpdates {
            winget: Some(WingetSetup {
                check_failed: true,
                ..Default::default()
            }),
            ..updates(Unspecified, &[], 2)
        };
        let big = updates(Known, &[&"x".repeat(MAX_LIST_BYTES)], 3);
        // The oversized list sends nothing, and the good list after it still clears the failure.
        for checked in [&good, &failed, &big, &good] {
            assert!(sent.send(&tx, Some(checked.clone())).await);
        }

        const ID: &str = "018f0000-0000-7000-8000-000000000001";
        // An Install outcome loses its oversized updates, so the Server still has `good`.
        let dir = tempfile::tempdir().unwrap();
        let task = dir.path().join(format!("software-install-{ID}"));
        std::fs::create_dir(&task).unwrap();
        let outcome = SoftwareInstallOutcome {
            id: ID.into(),
            updates: Some(big),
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
                    "outcome"
                }
                other => panic!("unexpected {other:?}"),
            })
            .collect();
        let known = Known.as_str_name();
        assert_eq!(got, [known, Unspecified.as_str_name(), known, "outcome"]);
    }

    #[tokio::test]
    async fn software_updates_are_sent_only_when_they_change() {
        use SoftwareUpdatesState::{Known, NotAvailable};
        let (tx, mut rx) = mpsc::channel(10);
        let sent = SoftwareUpdatesSent::default();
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
        let sent = SoftwareUpdatesSent::default();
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
