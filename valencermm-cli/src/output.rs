//! Tables for people, the same rows as JSON for scripts (`--json`).
use serde_json::{Map, Value};
use valencermm_proto::common::v1::{
    SoftwareInstallAction, SoftwareInstallResult, SoftwareInstallResultKind, SoftwareUpdatesState,
    WingetState,
};
use valencermm_proto::operator::v1::{
    Alert, Endpoint, Environment, InstalledSoftwareMatch, ListInstalledSoftwareResponse, ListLimit,
    ListPendingUpdatesResponse, ListSoftwareUpdatesResponse, Notification,
    SearchSoftwareCatalogResponse, SoftwareInstallRecord, SoftwareInstallStatus,
    SoftwareUpdateGroup, SoftwareUpdateMatch, TooLargeList, UpgradeSoftwareResponse, VersionCount,
};

pub struct Table {
    pub headers: Vec<&'static str>,
    pub rows: Vec<Vec<String>>,
}

/// Drops control characters so stored text cannot drive the terminal.
pub fn safe(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).collect()
}

impl Table {
    pub fn new(headers: &[&'static str]) -> Self {
        Self {
            headers: headers.to_vec(),
            rows: Vec::new(),
        }
    }

    pub fn row(&mut self, cells: Vec<String>) {
        self.rows.push(cells);
    }

    pub fn render(&self, json: bool) -> String {
        if json {
            let rows: Vec<Value> = self.rows.iter().map(|r| object(&self.headers, r)).collect();
            return serde_json::to_string_pretty(&rows).expect("strings serialize");
        }
        let widths: Vec<usize> = (0..self.headers.len())
            .map(|i| {
                self.rows
                    .iter()
                    .map(|r| r[i].chars().count())
                    .chain([self.headers[i].len()])
                    .max()
                    .unwrap_or(0)
            })
            .collect();
        let line = |cells: Vec<&str>| {
            let padded: Vec<String> = cells
                .iter()
                .zip(&widths)
                .map(|(c, w)| format!("{c:<w$}"))
                .collect();
            padded.join("  ").trim_end().to_owned()
        };
        let mut out = vec![line(self.headers.clone())];
        out.extend(
            self.rows
                .iter()
                .map(|r| line(r.iter().map(String::as_str).collect())),
        );
        out.join("\n")
    }
}

/// One record as `field: value` lines, or a JSON object.
pub fn details(fields: &[(&'static str, String)], json: bool) -> String {
    if json {
        let (keys, values): (Vec<&str>, Vec<String>) = fields.iter().cloned().unzip();
        return serde_json::to_string_pretty(&object(&keys, &values)).expect("strings serialize");
    }
    let width = fields.iter().map(|(k, _)| k.len()).max().unwrap_or(0);
    fields
        .iter()
        .map(|(k, v)| format!("{k:<width$}  {v}"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// An Environment's watched services as details.
pub fn watched_services_details(e: &Environment, json: bool) -> String {
    details(
        &[
            ("name", e.name.clone()),
            ("watched services", e.watched_services.join(", ")),
        ],
        json,
    )
}

/// An Environment's Required applications as details.
pub fn required_applications_details(e: &Environment, json: bool) -> String {
    details(
        &[
            ("name", e.name.clone()),
            (
                "required applications",
                e.required_winget_applications.join(", "),
            ),
        ],
        json,
    )
}

/// An Endpoint's excluded Required applications as details.
pub fn endpoint_required_applications_details(e: &Endpoint, json: bool) -> String {
    details(
        &[
            ("hostname", e.hostname.clone()),
            (
                "required applications excluded",
                e.required_applications_exclude.join(", "),
            ),
        ],
        json,
    )
}

fn object(keys: &[&str], values: &[String]) -> Value {
    let map: Map<String, Value> = keys
        .iter()
        .zip(values)
        .map(|(k, v)| (k.replace(' ', "_"), Value::String(v.clone())))
        .collect();
    Value::Object(map)
}

pub fn bytes(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut value = n as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{n} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

pub fn time(ts: Option<&prost_types::Timestamp>) -> String {
    ts.and_then(|t| chrono::DateTime::from_timestamp(t.seconds, t.nanos.max(0) as u32))
        .map(|t| t.format("%Y-%m-%d %H:%M:%SZ").to_string())
        .unwrap_or_else(|| "-".into())
}

/// The warning beside a list whose newer one was too large. `earlier` says when the list shown is
/// from, if there is one.
fn too_large_line(warning: Option<&TooLargeList>, earlier: Option<String>) -> Option<String> {
    let what = match warning?.limit() {
        ListLimit::ServerEntries => "store (over 20,000 entries)",
        ListLimit::AgentSize | ListLimit::Unspecified => "send (over 1 MiB)",
    };
    let mut line = format!("The Agent's last list was too large to {what}.");
    if let Some(earlier) = earlier {
        line.push_str(&format!(" This one is from {earlier}."));
    }
    Some(line)
}

/// The warning as the `too_large` key of `--json` output.
fn too_large_json(warning: Option<&TooLargeList>) -> Value {
    warning.map_or(Value::Null, |w| {
        let limit = match w.limit() {
            ListLimit::ServerEntries => "server_entries",
            ListLimit::AgentSize | ListLimit::Unspecified => "agent_size",
        };
        serde_json::json!({"limit": limit, "reported_at": time(w.reported_at.as_ref())})
    })
}

/// The pending Updates' warning line, which `--json` prints to stderr: its array has no room.
pub fn pending_too_large(r: &ListPendingUpdatesResponse) -> Option<String> {
    let earlier = if r.known {
        Some(time(r.refreshed_at.as_ref()))
    } else {
        (!r.updates.is_empty()).then(|| "an earlier check".into())
    };
    too_large_line(r.too_large.as_ref(), earlier)
}

/// The pending Updates as a refresh line and a table; JSON is the table rows alone.
pub fn render_updates(r: &ListPendingUpdatesResponse, json: bool) -> String {
    let dash = |s: Option<&String>| s.cloned().unwrap_or_else(|| "-".into());
    let mut t = Table::new(&[
        "title",
        "versions",
        "severity",
        "advisory",
        "first seen",
        "held",
    ]);
    for u in &r.updates {
        let security = if u.security == Some(true) {
            " (security)"
        } else {
            ""
        };
        t.row(vec![
            format!("{}{security}", u.title),
            format!(
                "{} -> {}",
                dash(u.installed_version.as_ref()),
                u.new_version
            ),
            dash(u.severity.as_ref()),
            dash(u.advisory_id.as_ref()),
            time(u.first_seen_at.as_ref()),
            u.hold.as_ref().map_or("-".into(), |h| {
                format!("held by {}: {}", safe(&h.r#match), safe(&h.note))
            }),
        ]);
    }
    if json {
        return t.render(true);
    }
    let refreshed = if r.known {
        format!("Update lists refreshed {}", time(r.refreshed_at.as_ref()))
    } else {
        "Update lists unknown".into()
    };
    let list = if r.updates.is_empty() {
        format!("{refreshed}\nNo pending Updates")
    } else {
        format!("{refreshed}\n{}", t.render(false))
    };
    match pending_too_large(r) {
        // With no earlier list, nothing may claim that it is empty.
        Some(warning) if !r.known && r.updates.is_empty() => warning,
        Some(warning) => format!("{warning}\n{list}"),
        None => list,
    }
}

/// An enum's proto name as lowercase words, e.g. `ALERT_KIND_HIGH_CPU` -> "high cpu".
fn enum_text(name: &str, prefix: &str) -> String {
    name.trim_start_matches(prefix)
        .to_lowercase()
        .replace('_', " ")
}

/// `resolved`, else `snoozed` while the snooze lies in the future, else `open`.
pub fn alert_state(a: &Alert, now: i64) -> &'static str {
    if a.resolved_at.is_some() {
        "resolved"
    } else if a.snoozed_until.as_ref().is_some_and(|t| t.seconds > now) {
        "snoozed"
    } else {
        "open"
    }
}

pub fn render_alerts(alerts: &[Alert], now: i64, json: bool) -> String {
    let mut t = Table::new(&[
        "id",
        "severity",
        "kind",
        "hostname",
        "environment",
        "message",
        "opened",
        "state",
    ]);
    for a in alerts {
        t.row(vec![
            a.id.clone(),
            enum_text(a.severity().as_str_name(), "ALERT_SEVERITY_"),
            enum_text(a.kind().as_str_name(), "ALERT_KIND_"),
            safe(&a.hostname),
            safe(&a.environment_name),
            safe(&a.message),
            time(a.opened_at.as_ref()),
            alert_state(a, now).into(),
        ]);
    }
    t.render(json)
}

/// One Alert as details, for the commands that change it.
pub fn alert_details(a: &Alert, now: i64, json: bool) -> String {
    let mut fields = vec![
        ("id", a.id.clone()),
        (
            "severity",
            enum_text(a.severity().as_str_name(), "ALERT_SEVERITY_"),
        ),
        ("kind", enum_text(a.kind().as_str_name(), "ALERT_KIND_")),
        ("hostname", safe(&a.hostname)),
        ("environment", safe(&a.environment_name)),
        ("message", safe(&a.message)),
        ("opened", time(a.opened_at.as_ref())),
        ("state", alert_state(a, now).into()),
    ];
    if a.snoozed_until.is_some() {
        fields.push(("snoozed until", time(a.snoozed_until.as_ref())));
    }
    if let Some(action) = &a.last_action {
        fields.push(("last action", safe(action)));
    }
    details(&fields, json)
}

/// Unread first (stable, so the Server's order holds within each group); `unread_only` drops the
/// read ones.
pub fn render_notifications(
    notifications: &[Notification],
    unread_only: bool,
    json: bool,
) -> String {
    let mut shown: Vec<&Notification> = notifications
        .iter()
        .filter(|n| !unread_only || n.read_at.is_none())
        .collect();
    shown.sort_by_key(|n| n.read_at.is_some());
    let mut t = Table::new(&[
        "id",
        "kind",
        "hostname",
        "environment",
        "time",
        "read",
        "detail",
    ]);
    for n in shown {
        t.row(vec![
            n.id.clone(),
            enum_text(n.kind().as_str_name(), "NOTIFICATION_KIND_"),
            safe(&n.hostname),
            safe(&n.environment_name),
            time(n.created_at.as_ref()),
            if n.read_at.is_some() {
                "read"
            } else {
                "unread"
            }
            .into(),
            safe(&n.detail),
        ]);
    }
    t.render(json)
}

/// Software search results, one row per package on an Endpoint.
pub fn render_software_matches(matches: &[InstalledSoftwareMatch], json: bool) -> String {
    let mut t = Table::new(&[
        "hostname",
        "endpoint id",
        "environment",
        "name",
        "version",
        "publisher",
    ]);
    for m in matches {
        t.row(vec![
            safe(&m.hostname),
            m.endpoint_id.clone(),
            safe(&m.environment),
            safe(&m.name),
            safe(&m.version),
            m.publisher.as_ref().map_or("-".into(), |p| safe(p)),
        ]);
    }
    t.render(json)
}

/// Software search results counted per package and version, in API order.
pub fn render_software_versions(versions: &[VersionCount], json: bool) -> String {
    let mut t = Table::new(&["package", "version", "endpoint count"]);
    for v in versions {
        t.row(vec![
            safe(&v.name),
            safe(&v.version),
            v.endpoint_count.to_string(),
        ]);
    }
    t.render(json)
}

/// The search tables' id column. Its JSON key stays `winget_id`, for what already reads it.
fn id_heading(json: bool) -> &'static str {
    if json {
        "winget id"
    } else {
        "id"
    }
}

/// Software update search results, one row per Endpoint and application.
pub fn render_software_update_matches(matches: &[SoftwareUpdateMatch], json: bool) -> String {
    let mut t = Table::new(&[
        "hostname",
        "environment",
        id_heading(json),
        "name",
        "installed -> available",
        "reported",
    ]);
    for m in matches {
        t.row(vec![
            safe(&m.hostname),
            safe(&m.environment),
            safe(&m.winget_id),
            safe(&m.name),
            format!("{} -> {}", safe(&m.installed), safe(&m.available)),
            time(m.reported_at.as_ref()),
        ]);
    }
    t.render(json)
}

/// Software update search results per application, in API order.
pub fn render_software_update_groups(groups: &[SoftwareUpdateGroup], json: bool) -> String {
    let mut t = Table::new(&[id_heading(json), "name", "endpoints", "available"]);
    for g in groups {
        t.row(vec![
            safe(&g.winget_id),
            safe(&g.name),
            g.endpoint_count.to_string(),
            safe(&g.newest_available),
        ]);
    }
    t.render(json)
}

/// The note after a Software update search about Endpoints it could not cover.
pub fn left_out_line(n: u32) -> String {
    format!("{n} Endpoint(s) left out: no known Software updates list (no winget or Homebrew, or never reported).")
}

/// What a winget catalog search found on an Endpoint.
pub fn render_catalog(r: &SearchSoftwareCatalogResponse, json: bool) -> String {
    let mut t = Table::new(&["id", "name", "version", "source"]);
    for p in &r.packages {
        t.row(vec![
            safe(&p.id),
            safe(&p.name),
            safe(&p.version),
            safe(&p.source),
        ]);
    }
    if json {
        let packages: Value = serde_json::from_str(&t.render(true)).expect("rendered JSON parses");
        let out = serde_json::json!({ "packages": packages, "more": r.more });
        return serde_json::to_string_pretty(&out).expect("values serialize");
    }
    let mut out = if r.packages.is_empty() {
        "no results".to_owned()
    } else {
        t.render(false)
    };
    if r.more {
        out.push_str("\nmore results, refine your search");
    }
    out
}

/// What a Check now on a macOS Endpoint found: the Server's Update counts are not of anything
/// checked there.
pub fn render_macos_check(json: bool) -> String {
    let done = "Check done. macOS reports no Updates.";
    if json {
        serde_json::json!({ "result": done }).to_string()
    } else {
        done.into()
    }
}

/// The Software updates winget or, on macOS, Homebrew reported; a never-reported list or an
/// Endpoint without either says so.
pub fn render_software_updates(
    r: &ListSoftwareUpdatesResponse,
    endpoint: &str,
    macos: bool,
    json: bool,
) -> String {
    let mut t = Table::new(&["id", "name", "installed", "available"]);
    for i in &r.items {
        t.row(vec![
            safe(&i.id),
            safe(&i.name),
            safe(&i.installed),
            safe(&i.available),
        ]);
    }
    let state = r.state();
    let command = format!("valencermm software bootstrap-winget {endpoint}");
    if json {
        let items: Value = serde_json::from_str(&t.render(true)).expect("rendered JSON parses");
        let collected_at = r
            .collected_at
            .as_ref()
            .map(|_| time(r.collected_at.as_ref()));
        return serde_json::to_string_pretty(&serde_json::json!({
            "state": state.as_str_name(),
            "collected_at": collected_at,
            "items": items,
            "too_large": too_large_json(r.too_large.as_ref()),
            "winget_setup": r.winget.as_ref().map(|w| serde_json::json!({
                "state": w.state().as_str_name(),
                "version": w.version,
                "supported": w.supported,
                "check_failed": w.check_failed,
                "fix_command": (w.supported
                    && matches!(
                        w.state(),
                        WingetState::Missing | WingetState::TooOld | WingetState::Unusable
                    ))
                .then_some(&command),
            })),
        }))
        .expect("strings serialize");
    }
    let unsupported = "not supported on this Windows version";
    if let Some(w) = r.winget.as_ref().filter(|w| w.check_failed) {
        let offer = if w.supported {
            format!(". Upgrade it with: {command}")
        } else {
            format!(": {unsupported}.")
        };
        let mut lines = Vec::new();
        match w.state() {
            WingetState::TooOld => lines.push(format!(
                "winget too old (version {}){offer}",
                safe(&w.version)
            )),
            WingetState::Unusable => {
                lines.push(format!("winget cannot be used on this Endpoint{offer}"))
            }
            WingetState::Missing | WingetState::NewEnough | WingetState::Unspecified => {}
        }
        lines.push("The last check for Software updates failed.".into());
        // The list from an earlier check, if there is one.
        if state == SoftwareUpdatesState::Known {
            let collected = time(r.collected_at.as_ref());
            lines.push(if r.items.is_empty() {
                format!("No Software updates, as of {collected}.")
            } else {
                format!(
                    "Software updates collected {collected}\n{}",
                    t.render(false)
                )
            });
        }
        return lines.join("\n");
    }
    let list = match state {
        SoftwareUpdatesState::Unspecified => {
            "The Agent has never reported Software updates.".into()
        }
        SoftwareUpdatesState::NotAvailable if macos => {
            "Homebrew not available on this Endpoint.".into()
        }
        SoftwareUpdatesState::NotAvailable => "winget is not available on this Endpoint.".into(),
        SoftwareUpdatesState::Known if r.items.is_empty() => "No Software updates.".into(),
        SoftwareUpdatesState::Known => format!(
            "Software updates collected {}\n{}",
            time(r.collected_at.as_ref()),
            t.render(false)
        ),
    };
    let known = state == SoftwareUpdatesState::Known;
    let earlier = known.then(|| time(r.collected_at.as_ref()));
    let list = match too_large_line(r.too_large.as_ref(), earlier) {
        Some(warning) if known => format!("{warning}\n{list}"),
        // It replaces "never reported" and "not available".
        Some(warning) => warning,
        None => list,
    };
    let Some(w) = &r.winget else {
        return list;
    };
    match w.state() {
        WingetState::Missing if w.supported => format!("{list}\nInstall it with: {command}"),
        WingetState::Missing => {
            format!("winget is not available on this Endpoint: {unsupported}.")
        }
        WingetState::TooOld if w.supported => format!(
            "winget too old (version {}). Upgrade it with: {command}\n{list}",
            safe(&w.version)
        ),
        WingetState::TooOld => format!(
            "winget too old (version {}): {unsupported}.\n{list}",
            safe(&w.version)
        ),
        // Unusable only comes with a failed check, handled above.
        WingetState::NewEnough | WingetState::Unusable | WingetState::Unspecified => list,
    }
}

pub fn software_install_status_text(status: i32) -> &'static str {
    match SoftwareInstallStatus::try_from(status) {
        Ok(SoftwareInstallStatus::Running) => "running",
        Ok(SoftwareInstallStatus::Finished) => "finished",
        Ok(SoftwareInstallStatus::SkippedOffline) => "skipped (offline)",
        Ok(SoftwareInstallStatus::NotAvailable) => "not available",
        Ok(SoftwareInstallStatus::RejectedBusy) => "rejected (busy)",
        Ok(SoftwareInstallStatus::NothingToInstall) => "nothing to install",
        Ok(SoftwareInstallStatus::Lost) => "lost",
        Ok(SoftwareInstallStatus::Waiting) => "waiting for its turn",
        Ok(SoftwareInstallStatus::AgentTooOld) => "Agent too old",
        _ => "unknown",
    }
}

/// One application's result; a failed or removed one carries the HRESULT, a failed Linux one the
/// last error lines. On Linux (`linux`) an already installed package is not "up to date".
pub fn software_install_result_text(r: &SoftwareInstallResult, linux: bool) -> String {
    format!(
        "{}: {}",
        safe(&r.winget_id),
        software_install_outcome(r, linux)
    )
}

fn software_install_outcome(r: &SoftwareInstallResult, linux: bool) -> String {
    let hresult = r.hresult.map(|h| format!(" (HRESULT 0x{:08X})", h as u32));
    let kind = match SoftwareInstallResultKind::try_from(r.kind) {
        Ok(SoftwareInstallResultKind::Installed) => "installed",
        Ok(SoftwareInstallResultKind::Upgraded) => "upgraded",
        Ok(SoftwareInstallResultKind::AlreadyUpToDate) if linux => "already installed",
        Ok(SoftwareInstallResultKind::AlreadyUpToDate) => "already up to date",
        Ok(SoftwareInstallResultKind::NotFound) => "not found",
        Ok(SoftwareInstallResultKind::Failed) => "failed",
        Ok(SoftwareInstallResultKind::TimedOut) => "timed out",
        Ok(SoftwareInstallResultKind::Removed) => "removed",
        Ok(SoftwareInstallResultKind::Cancelled) => "cancelled",
        Ok(SoftwareInstallResultKind::Uninstalled) => "uninstalled",
        Ok(SoftwareInstallResultKind::NotInstalled) => "not installed",
        Ok(SoftwareInstallResultKind::Held) => "held",
        Ok(SoftwareInstallResultKind::Busy) => "busy",
        Ok(SoftwareInstallResultKind::AlreadyInstalled) => "already installed",
        Ok(SoftwareInstallResultKind::RefusedOlder) => "refused (older than installed)",
        Ok(SoftwareInstallResultKind::VersionNotComparable) => "version not comparable",
        Ok(SoftwareInstallResultKind::VersionNotFound) => "version not found",
        Ok(SoftwareInstallResultKind::RefusedProtected) => "refused: protected",
        Ok(SoftwareInstallResultKind::RefusedDependents) => "refused: would change other packages",
        Ok(SoftwareInstallResultKind::NotSupported) => "not supported on this Windows version",
        Ok(SoftwareInstallResultKind::AlreadyAvailable) => "already available",
        _ => "unknown",
    };
    let reboot = if r.reboot_required {
        ", reboot required"
    } else {
        ""
    };
    let tail: String = r
        .error_tail
        .lines()
        .map(|l| format!("\n  {}", safe(l)))
        .collect();
    format!("{kind}{}{reboot}{tail}", hresult.unwrap_or_default())
}

/// Whether the install still runs or waits for its turn.
pub fn software_install_unfinished(r: &SoftwareInstallRecord) -> bool {
    matches!(
        SoftwareInstallStatus::try_from(r.status),
        Ok(SoftwareInstallStatus::Running | SoftwareInstallStatus::Waiting)
    )
}

/// Whether the Server accepted the request, so that it runs, ran or waits for its turn.
pub fn software_install_accepted(r: &SoftwareInstallRecord) -> bool {
    software_install_unfinished(r) || r.status == SoftwareInstallStatus::Finished as i32
}

/// Whether the record is not an uninstall: a Server from before uninstall existed ignores the
/// action and installs the ids.
pub fn not_an_uninstall(r: &SoftwareInstallRecord) -> bool {
    r.action != SoftwareInstallAction::Uninstall as i32
}

/// The `--wait` exit decision: finished, and every application installed, upgraded, already up
/// to date, uninstalled, not installed, held or (Install winget) already available.
pub fn software_install_succeeded(r: &SoftwareInstallRecord) -> bool {
    r.status == SoftwareInstallStatus::Finished as i32
        && !r.results.is_empty()
        && r.results.iter().all(|x| {
            matches!(
                SoftwareInstallResultKind::try_from(x.kind),
                Ok(SoftwareInstallResultKind::Installed
                    | SoftwareInstallResultKind::Upgraded
                    | SoftwareInstallResultKind::AlreadyUpToDate
                    | SoftwareInstallResultKind::AlreadyInstalled
                    | SoftwareInstallResultKind::RefusedOlder
                    | SoftwareInstallResultKind::VersionNotComparable
                    | SoftwareInstallResultKind::Uninstalled
                    | SoftwareInstallResultKind::NotInstalled
                    | SoftwareInstallResultKind::Held
                    | SoftwareInstallResultKind::AlreadyAvailable)
            )
        })
}

fn software_install_results(r: &SoftwareInstallRecord) -> String {
    r.results
        .iter()
        .map(|x| software_install_result_text(x, r.package_manager.is_some()))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Who cancelled the install and when, if anyone did.
fn software_install_cancel_text(r: &SoftwareInstallRecord) -> Option<String> {
    let by = safe(r.cancelled_by.as_deref()?);
    let at = time(r.cancelled_at.as_ref());
    Some(if r.status == SoftwareInstallStatus::Running as i32 {
        format!("cancel requested by {by} at {at}")
    } else if r.status == SoftwareInstallStatus::Lost as i32 {
        // Never confirmed: the Agent has no record of it.
        format!("cancel was requested by {by} at {at}")
    } else {
        format!("cancelled by {by} at {at}")
    })
}

pub fn render_software_install(r: &SoftwareInstallRecord, json: bool) -> String {
    let mut fields = vec![
        ("id", r.id.clone()),
        ("endpoint", safe(&r.endpoint_hostname)),
        ("operator", safe(&r.operator_username)),
        ("status", software_install_status_text(r.status).into()),
        ("created", time(r.created_at.as_ref())),
        ("finished", time(r.finished_at.as_ref())),
        ("applications", safe(&r.ids.join(", "))),
        ("version", r.version.as_deref().map_or("-".into(), safe)),
        ("results", software_install_results(r)),
        (
            "reboot required",
            if r.results.iter().any(|x| x.reboot_required) {
                "yes"
            } else {
                "no"
            }
            .into(),
        ),
    ];
    if let Some(manager) = &r.package_manager {
        fields.push(("package manager", safe(manager)));
    }
    if let Some(cancel) = software_install_cancel_text(r) {
        fields.push(("cancel", cancel));
    }
    details(&fields, json)
}

/// One row per Endpoint: its outcome, and the install id when one started or waits. The `refused`
/// and `access_lost` Endpoints, known only by id, come last.
pub fn render_environment_software_installs(
    rs: &[SoftwareInstallRecord],
    refused: &[String],
    access_lost: &[String],
    json: bool,
) -> String {
    let mut t = Table::new(&["Endpoint", "Outcome", "Install id"]);
    for r in rs {
        let started = software_install_unfinished(r);
        t.row(vec![
            safe(&r.endpoint_hostname),
            match SoftwareInstallStatus::try_from(r.status) {
                Ok(SoftwareInstallStatus::Running) => "started",
                // The Server finishes an install at once only when every id is held.
                Ok(SoftwareInstallStatus::Finished) => "held",
                _ => software_install_status_text(r.status),
            }
            .into(),
            if started { r.id.clone() } else { String::new() },
        ]);
    }
    for id in refused {
        t.row(vec![
            safe(id),
            "refused (no access or deleted)".into(),
            String::new(),
        ]);
    }
    access_lost_rows(&mut t, access_lost);
    t.render(json)
}

fn access_lost_rows(t: &mut Table, endpoint_ids: &[String]) {
    for id in endpoint_ids {
        t.row(vec![
            safe(id),
            "access to the Environment was lost".into(),
            String::new(),
        ]);
    }
}

/// How one Endpoint's part of `software bootstrap-winget --environment --wait` ended.
pub enum BootstrapEnd {
    /// Refused at the request.
    Refused,
    /// Accepted, and the record is the ended one.
    Ended,
    /// Accepted, but asking how it ended failed with this error.
    Unknown(String),
}

/// How `software bootstrap-winget --environment --wait` ended: one row per Endpoint, and whether
/// every accepted install succeeded and no access was lost. Accepted ones have their id shown and
/// decide the exit code.
pub fn render_environment_bootstrap(
    rs: &[(SoftwareInstallRecord, BootstrapEnd)],
    access_lost: &[String],
    json: bool,
) -> (String, bool) {
    let mut t = Table::new(&["Endpoint", "Outcome", "Install id"]);
    for (r, end) in rs {
        let outcome: Vec<String> = match end {
            BootstrapEnd::Unknown(error) => vec![format!("result unknown: {}", safe(error))],
            _ => r
                .results
                .iter()
                .map(|x| software_install_outcome(x, false))
                .collect(),
        };
        t.row(vec![
            safe(&r.endpoint_hostname),
            if outcome.is_empty() {
                software_install_status_text(r.status).into()
            } else {
                outcome.join("; ").replace("\n  ", "; ")
            },
            match end {
                BootstrapEnd::Refused => String::new(),
                _ => r.id.clone(),
            },
        ]);
    }
    access_lost_rows(&mut t, access_lost);
    let ok = access_lost.is_empty()
        && rs.iter().all(|(r, end)| match end {
            BootstrapEnd::Refused => true,
            BootstrapEnd::Ended => software_install_succeeded(r),
            BootstrapEnd::Unknown(_) => false,
        });
    (t.render(json), ok)
}

/// The outcomes of `software install --upgrade`.
pub fn render_software_upgrade(winget_id: &str, r: &UpgradeSoftwareResponse, json: bool) -> String {
    if !json && r.installs.is_empty() && r.refused_endpoint_ids.is_empty() {
        return format!("No Endpoint in reach lists {winget_id} as a Software update.");
    }
    render_environment_software_installs(&r.installs, &r.refused_endpoint_ids, &[], json)
}

/// The history, newest first as given.
pub fn render_software_installs(rs: &[SoftwareInstallRecord], json: bool) -> String {
    let mut t = Table::new(&[
        "id", "created", "operator", "action", "version", "status", "results",
    ]);
    for r in rs {
        t.row(vec![
            r.id.clone(),
            time(r.created_at.as_ref()),
            safe(&r.operator_username),
            match r.action() {
                SoftwareInstallAction::Uninstall => "uninstall",
                SoftwareInstallAction::BootstrapWinget => "install winget",
                _ => "install",
            }
            .into(),
            r.version.as_deref().map_or("-".into(), safe),
            match software_install_cancel_text(r) {
                Some(cancel) => format!("{} ({cancel})", software_install_status_text(r.status)),
                None => software_install_status_text(r.status).into(),
            },
            safe(&software_install_results(r)).replace('\n', "; "),
        ]);
    }
    t.render(json)
}

/// The installed software whose name contains `name` (any case); a never-reported list says so.
pub fn render_software(
    r: &ListInstalledSoftwareResponse,
    name: Option<&str>,
    json: bool,
) -> String {
    let needle = name.map(str::to_lowercase);
    let dash = |s: Option<&String>| s.map_or("-".into(), |s| safe(s));
    let mut t = Table::new(&["name", "version", "publisher", "architecture"]);
    for i in r.items.iter().filter(|i| {
        needle
            .as_ref()
            .is_none_or(|n| i.name.to_lowercase().contains(n))
    }) {
        t.row(vec![
            safe(&i.name),
            safe(&i.version),
            dash(i.publisher.as_ref()),
            dash(i.architecture.as_ref()),
        ]);
    }
    let reported = r.reported_at.as_ref();
    if json {
        let items: Value = serde_json::from_str(&t.render(true)).expect("rendered JSON parses");
        let reported_at = reported.map(|_| time(reported));
        return serde_json::to_string_pretty(&serde_json::json!({
            "reported_at": reported_at,
            "items": items,
            "too_large": too_large_json(r.too_large.as_ref()),
        }))
        .expect("strings serialize");
    }
    let warning = too_large_line(r.too_large.as_ref(), reported.map(|_| time(reported)));
    if reported.is_none() {
        return warning.unwrap_or_else(|| "The Agent has never reported a software list.".into());
    }
    let list = format!(
        "Software list reported {}\n{}",
        time(reported),
        t.render(false)
    );
    match warning {
        Some(warning) => format!("{warning}\n{list}"),
        None => list,
    }
}
/// "YYYY-MM-DD" (the end of that day, UTC) or an RFC 3339 time.
pub fn parse_until(s: &str) -> anyhow::Result<chrono::DateTime<chrono::Utc>> {
    if let Ok(d) = chrono::NaiveDate::parse_from_str(s, "%Y-%m-%d") {
        return Ok(d.and_hms_opt(23, 59, 59).expect("valid time").and_utc());
    }
    Ok(chrono::DateTime::parse_from_rfc3339(s)
        .map_err(|_| anyhow::anyhow!("invalid time {s:?}; use YYYY-MM-DD or RFC 3339"))?
        .to_utc())
}

/// "7d", "12h", "30m", "45s".
pub fn parse_duration(s: &str) -> anyhow::Result<chrono::Duration> {
    let (num, unit) = s.split_at(s.len().saturating_sub(1));
    let n: i64 = num
        .parse()
        .map_err(|_| anyhow::anyhow!("invalid duration {s:?}; use e.g. 30m, 12h or 7d"))?;
    anyhow::ensure!(n > 0, "duration must be positive");
    Ok(match unit {
        "s" => chrono::Duration::seconds(n),
        "m" => chrono::Duration::minutes(n),
        "h" => chrono::Duration::hours(n),
        "d" => chrono::Duration::days(n),
        _ => anyhow::bail!("invalid duration {s:?}; use e.g. 30m, 12h or 7d"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use valencermm_proto::common::v1::{SoftwareItem, WingetSetup};
    use valencermm_proto::operator::v1::{AlertKind, AlertSeverity, NotificationKind};

    #[test]
    fn until_is_a_day_or_a_time() {
        assert_eq!(
            parse_until("2030-01-02").unwrap().to_rfc3339(),
            "2030-01-02T23:59:59+00:00"
        );
        assert_eq!(
            parse_until("2030-01-02T03:04:05+02:00")
                .unwrap()
                .to_rfc3339(),
            "2030-01-02T01:04:05+00:00"
        );
        assert!(parse_until("soon").is_err());
    }

    #[test]
    fn table_aligns_and_json_uses_the_headers() {
        let mut t = Table::new(&["name", "last seen"]);
        t.row(vec!["web-01".into(), "now".into()]);
        t.row(vec!["db".into(), "-".into()]);
        assert_eq!(t.render(false), "name    last seen\nweb-01  now\ndb      -");
        let json: Value = serde_json::from_str(&t.render(true)).unwrap();
        assert_eq!(json[0]["last_seen"], "now");
    }

    #[test]
    fn catalog_rows_are_printed_without_control_characters() {
        let mut r = SearchSoftwareCatalogResponse::default();
        assert_eq!(render_catalog(&r, false), "no results");
        r.packages
            .push(valencermm_proto::common::v1::CatalogPackage {
                id: "Git.Git".into(),
                name: "G\x1bit".into(),
                version: "2.0".into(),
                source: "winget".into(),
            });
        r.more = true;
        let text = render_catalog(&r, false);
        assert!(!text.contains('\x1b'));
        assert!(text.contains("Git.Git  Git   2.0      winget"), "{text}");
        assert!(text.ends_with("\nmore results, refine your search"));
    }

    #[test]
    fn safe_drops_control_characters() {
        assert_eq!(safe("a\x1b[31mb"), "a[31mb");
        assert_eq!(safe("plain text"), "plain text");
    }

    #[test]
    fn held_by_text_has_no_escape() {
        let r = ListPendingUpdatesResponse {
            too_large: None,
            known: true,
            updates: vec![valencermm_proto::operator::v1::PendingUpdate {
                hold: Some(valencermm_proto::operator::v1::Hold {
                    r#match: "k\x1b*".into(),
                    note: "a\x1b[31mb".into(),
                    ..Default::default()
                }),
                ..Default::default()
            }],
            ..Default::default()
        };
        assert!(!render_updates(&r, false).contains('\x1b'));
        assert!(!render_updates(&r, true).contains("\\u001b"));
    }

    #[test]
    fn pending_updates_render_as_text_and_json() {
        use valencermm_proto::operator::v1::PendingUpdate;
        let at = |seconds| Some(prost_types::Timestamp { seconds, nanos: 0 });
        let mut r = ListPendingUpdatesResponse {
            too_large: None,
            refreshed_at: at(1_767_323_045),
            known: true,
            updates: vec![
                PendingUpdate {
                    title: "Kernel".into(),
                    installed_version: Some("1.0".into()),
                    new_version: "1.1".into(),
                    security: Some(true),
                    severity: Some("high".into()),
                    advisory_id: Some("KB1".into()),
                    first_seen_at: at(1_767_225_600),
                    hold: Some(valencermm_proto::operator::v1::Hold {
                        r#match: "kern*".into(),
                        note: "pinned".into(),
                        ..Default::default()
                    }),
                },
                PendingUpdate {
                    title: "Editor".into(),
                    new_version: "2".into(),
                    first_seen_at: at(1_767_225_600),
                    ..Default::default()
                },
            ],
        };
        assert_eq!(
            render_updates(&r, false),
            "Update lists refreshed 2026-01-02 03:04:05Z\n\
             title              versions    severity  advisory  first seen            held\n\
             Kernel (security)  1.0 -> 1.1  high      KB1       2026-01-01 00:00:00Z  held by kern*: pinned\n\
             Editor             - -> 2      -         -         2026-01-01 00:00:00Z  -"
        );
        let json: Value = serde_json::from_str(&render_updates(&r, true)).unwrap();
        assert_eq!(json[0]["title"], "Kernel (security)");
        assert_eq!(json[1]["versions"], "- -> 2");
        assert_eq!(json[1]["first_seen"], "2026-01-01 00:00:00Z");

        r.known = false;
        r.refreshed_at = None;
        assert!(render_updates(&r, false).starts_with("Update lists unknown\ntitle"));
        r.updates.clear();
        assert_eq!(
            render_updates(&r, false),
            "Update lists unknown\nNo pending Updates"
        );
        assert_eq!(render_updates(&r, true), "[]");
    }

    fn ts(seconds: i64) -> Option<prost_types::Timestamp> {
        Some(prost_types::Timestamp { seconds, nanos: 0 })
    }

    #[test]
    fn the_environment_output_shows_the_watch_list() {
        let e = Environment {
            name: "Home".into(),
            watched_services: vec!["nginx".into(), "sshd.service".into()],
            ..Default::default()
        };
        assert_eq!(
            watched_services_details(&e, false),
            "name              Home\nwatched services  nginx, sshd.service"
        );
        let j: Value = serde_json::from_str(&watched_services_details(&e, true)).unwrap();
        assert_eq!(j["watched_services"], "nginx, sshd.service");
    }

    #[test]
    fn alert_states_and_rendering() {
        let mut a = Alert {
            id: "a1".into(),
            hostname: "web1".into(),
            environment_name: "Home".into(),
            message: "Offline".into(),
            severity: AlertSeverity::Warning as i32,
            kind: AlertKind::HighCpu as i32,
            opened_at: ts(1_767_225_600),
            ..Default::default()
        };
        assert_eq!(alert_state(&a, 100), "open");
        a.snoozed_until = ts(200);
        assert_eq!(alert_state(&a, 100), "snoozed");
        assert_eq!(alert_state(&a, 300), "open");
        a.resolved_at = ts(50);
        assert_eq!(alert_state(&a, 100), "resolved");
        a.last_action = Some("on it".into());
        let d = alert_details(&a, 100, false);
        assert!(d.contains("state          resolved"));
        assert!(d.contains("snoozed until"));
        assert!(d.contains("last action    on it"));
        assert_eq!(
            render_alerts(std::slice::from_ref(&a), 100, false),
            "id  severity  kind      hostname  environment  message  opened                state\n\
             a1  warning   high cpu  web1      Home         Offline  2026-01-01 00:00:00Z  resolved"
        );
        let j: Value = serde_json::from_str(&render_alerts(&[a.clone()], 100, true)).unwrap();
        assert_eq!(j[0]["state"], "resolved");
        let j: Value = serde_json::from_str(&alert_details(&a, 100, true)).unwrap();
        assert_eq!(j["last_action"], "on it");
    }

    #[test]
    fn notifications_unread_first() {
        let n = |id: &str, read: bool| Notification {
            id: id.into(),
            environment_id: "e1".into(),
            environment_name: "Home".into(),
            kind: NotificationKind::HighCpu as i32,
            created_at: ts(0),
            read_at: if read { ts(1) } else { None },
            ..Default::default()
        };
        let all = [n("r1", true), n("u1", false), n("r2", true), n("u2", false)];
        let ids = |s: String| -> Vec<String> {
            let j: Value = serde_json::from_str(&s).unwrap();
            j.as_array()
                .unwrap()
                .iter()
                .map(|r| r["id"].as_str().unwrap().to_owned())
                .collect()
        };
        assert_eq!(
            ids(render_notifications(&all, false, true)),
            ["u1", "u2", "r1", "r2"]
        );
        assert_eq!(ids(render_notifications(&all, true, true)), ["u1", "u2"]);
        let t = render_notifications(&all[..1], false, false);
        assert!(t.contains("Home") && t.contains("high cpu") && t.contains("read"));
    }

    #[test]
    fn software_versions_table_and_json() {
        let v =
            [("openssl", "3.0", 2), ("libssl3", "3.1", 1)].map(|(name, version, n)| VersionCount {
                name: name.into(),
                version: version.into(),
                endpoint_count: n,
            });
        let t = render_software_versions(&v, false);
        let mut lines = t.lines();
        let head: Vec<_> = lines.next().unwrap().split_whitespace().collect();
        assert_eq!(head, ["package", "version", "endpoint", "count"]);
        assert!(lines.next().unwrap().starts_with("openssl"));
        let j: Value = serde_json::from_str(&render_software_versions(&v, true)).unwrap();
        assert_eq!(j[0]["package"], "openssl");
        assert_eq!(j[0]["version"], "3.0");
        assert_eq!(j[1]["endpoint_count"], "1");
    }

    #[test]
    fn software_update_search_tables_and_left_out_line() {
        let m = [SoftwareUpdateMatch {
            hostname: "h1".into(),
            environment: "lab".into(),
            winget_id: "Git.Git".into(),
            name: "Git".into(),
            installed: "2.9".into(),
            available: "2.10".into(),
            source: "winget".into(),
            ..Default::default()
        }];
        let t = render_software_update_matches(&m, false);
        let mut lines = t.lines();
        assert!(lines.next().unwrap().starts_with("hostname"));
        let row: Vec<_> = lines.next().unwrap().split_whitespace().collect();
        assert_eq!(
            row,
            ["h1", "lab", "Git.Git", "Git", "2.9", "->", "2.10", "-"]
        );
        let g = [SoftwareUpdateGroup {
            winget_id: "Git.Git".into(),
            name: "Git".into(),
            endpoint_count: 3,
            newest_available: "2.10".into(),
            endpoint_ids: Vec::new(),
            source: "winget".into(),
        }];
        let t = render_software_update_groups(&g, false);
        let row: Vec<_> = t.lines().nth(1).unwrap().split_whitespace().collect();
        assert_eq!(row, ["Git.Git", "Git", "3", "2.10"]);
        assert!(t.starts_with("id "));
        let j: Value = serde_json::from_str(&render_software_update_groups(&g, true)).unwrap();
        assert_eq!(j[0]["winget_id"], "Git.Git");
        assert_eq!(
            left_out_line(2),
            "2 Endpoint(s) left out: no known Software updates list (no winget or Homebrew, or never reported)."
        );
    }

    #[test]
    fn software_updates_table_and_messages() {
        use valencermm_proto::common::v1::SoftwareUpdate;
        let mut r = ListSoftwareUpdatesResponse {
            too_large: None,
            state: SoftwareUpdatesState::Known as i32,
            items: vec![SoftwareUpdate {
                id: "WinFsp.WinFsp".into(),
                name: "WinFsp 2025".into(),
                installed: "2.1".into(),
                available: "2.2".into(),
                source: "winget".into(),
            }],
            collected_at: ts(1_767_225_600),
            winget: None,
        };
        let t = render_software_updates(&r, "pc-1", false, false);
        assert!(t.starts_with("Software updates collected 2026-01-01 00:00:00Z\nid"));
        assert!(t.contains("WinFsp.WinFsp  WinFsp 2025  2.1        2.2"));
        let j: Value =
            serde_json::from_str(&render_software_updates(&r, "pc-1", false, true)).unwrap();
        assert_eq!(j["items"][0]["id"], "WinFsp.WinFsp");
        r.items.clear();
        assert_eq!(
            render_software_updates(&r, "pc-1", false, false),
            "No Software updates."
        );
        r.state = SoftwareUpdatesState::NotAvailable as i32;
        assert_eq!(
            render_software_updates(&r, "pc-1", false, false),
            "winget is not available on this Endpoint."
        );
        assert_eq!(
            render_software_updates(&r, "mac-1", true, false),
            "Homebrew not available on this Endpoint."
        );
        r.state = SoftwareUpdatesState::Unspecified as i32;
        assert!(render_software_updates(&r, "pc-1", false, false).contains("never reported"));
        assert_eq!(
            render_macos_check(false),
            "Check done. macOS reports no Updates."
        );
        let j: Value = serde_json::from_str(&render_macos_check(true)).unwrap();
        assert_eq!(j["result"], "Check done. macOS reports no Updates.");
    }

    #[test]
    fn software_updates_say_when_the_last_check_failed() {
        use valencermm_proto::common::v1::SoftwareUpdate;
        const F: &str = "The last check for Software updates failed.";
        let collected = "2026-01-01 00:00:00Z";
        let report = |winget_state: WingetState, supported, state: SoftwareUpdatesState| {
            ListSoftwareUpdatesResponse {
                too_large: None,
                state: state as i32,
                items: Vec::new(),
                collected_at: (state != SoftwareUpdatesState::Unspecified)
                    .then(|| ts(1_767_225_600).unwrap()),
                winget: Some(WingetSetup {
                    state: winget_state as i32,
                    version: "1.10.0".into(),
                    supported,
                    check_failed: true,
                }),
            }
        };
        let upgrade = "Upgrade it with: valencermm software bootstrap-winget pc-1";
        let unsupported = "not supported on this Windows version.";
        for (winget_state, supported, line) in [
            (
                WingetState::TooOld,
                true,
                format!("winget too old (version 1.10.0). {upgrade}\n"),
            ),
            (
                WingetState::TooOld,
                false,
                format!("winget too old (version 1.10.0): {unsupported}\n"),
            ),
            (
                WingetState::Unusable,
                true,
                format!("winget cannot be used on this Endpoint. {upgrade}\n"),
            ),
            (
                WingetState::Unusable,
                false,
                format!("winget cannot be used on this Endpoint: {unsupported}\n"),
            ),
            (WingetState::NewEnough, true, String::new()),
            (WingetState::NewEnough, false, String::new()),
            (WingetState::Unspecified, false, String::new()),
        ] {
            let text =
                |r: &ListSoftwareUpdatesResponse| render_software_updates(r, "pc-1", false, false);
            for state in [
                SoftwareUpdatesState::Unspecified,
                SoftwareUpdatesState::NotAvailable,
            ] {
                let r = report(winget_state, supported, state);
                assert_eq!(text(&r), format!("{line}{F}"));
            }
            let mut r = report(winget_state, supported, SoftwareUpdatesState::Known);
            assert_eq!(
                text(&r),
                format!("{line}{F}\nNo Software updates, as of {collected}.")
            );
            r.items.push(SoftwareUpdate {
                id: "A.A".into(),
                ..Default::default()
            });
            assert!(text(&r).starts_with(&format!(
                "{line}{F}\nSoftware updates collected {collected}\nid"
            )));
            assert!(text(&r).contains("A.A"));

            let j: Value =
                serde_json::from_str(&render_software_updates(&r, "pc-1", false, true)).unwrap();
            assert_eq!(j["winget_setup"]["check_failed"], true);
            let offered =
                supported && matches!(winget_state, WingetState::TooOld | WingetState::Unusable);
            assert_eq!(
                j["winget_setup"]["fix_command"].as_str(),
                offered.then_some("valencermm software bootstrap-winget pc-1")
            );
        }
    }

    #[test]
    fn software_updates_say_when_winget_is_missing_or_too_old() {
        let render = |state: WingetState, supported, json| {
            let missing = state == WingetState::Missing;
            let r = ListSoftwareUpdatesResponse {
                too_large: None,
                state: if missing {
                    SoftwareUpdatesState::NotAvailable
                } else {
                    SoftwareUpdatesState::Known
                } as i32,
                items: Vec::new(),
                collected_at: ts(1_767_225_600),
                winget: Some(WingetSetup {
                    state: state as i32,
                    version: if missing { "" } else { "1.10.0" }.into(),
                    supported,
                    check_failed: false,
                }),
            };
            render_software_updates(&r, "pc-1", false, json)
        };
        let text = |state, supported| render(state, supported, false);
        assert_eq!(
            text(WingetState::Missing, true),
            "winget is not available on this Endpoint.\n\
             Install it with: valencermm software bootstrap-winget pc-1"
        );
        assert_eq!(
            text(WingetState::Missing, false),
            "winget is not available on this Endpoint: not supported on this Windows version."
        );
        assert_eq!(
            text(WingetState::TooOld, true),
            "winget too old (version 1.10.0). \
             Upgrade it with: valencermm software bootstrap-winget pc-1\nNo Software updates."
        );
        assert_eq!(
            text(WingetState::TooOld, false),
            "winget too old (version 1.10.0): not supported on this Windows version.\n\
             No Software updates."
        );
        for supported in [true, false] {
            assert_eq!(
                text(WingetState::NewEnough, supported),
                "No Software updates."
            );
        }
        let json = |r: String| serde_json::from_str::<Value>(&r).unwrap();
        assert_eq!(
            json(render(WingetState::TooOld, true, true))["winget_setup"],
            serde_json::json!({
                "state": "WINGET_STATE_TOO_OLD", "version": "1.10.0", "supported": true,
                "check_failed": false,
                "fix_command": "valencermm software bootstrap-winget pc-1",
            })
        );
        let unreported = ListSoftwareUpdatesResponse::default();
        assert!(
            json(render_software_updates(&unreported, "pc-1", false, true))["winget_setup"]
                .is_null()
        );
    }

    #[test]
    fn software_filter_and_never_reported() {
        let item = |name: &str, publisher: Option<&str>| SoftwareItem {
            name: name.into(),
            version: "1".into(),
            publisher: publisher.map(Into::into),
            architecture: None,
        };
        let mut r = ListInstalledSoftwareResponse {
            too_large: None,
            reported_at: ts(1_767_225_600),
            items: vec![item("firefox", Some("Mozilla")), item("vim", None)],
        };
        let t = render_software(&r, Some("Fire"), false);
        assert!(t.starts_with("Software list reported 2026-01-01 00:00:00Z\nname"));
        assert!(t.contains("firefox  1        Mozilla    -") && !t.contains("vim"));
        assert!(render_software(&r, None, false).contains("vim"));
        let j: Value = serde_json::from_str(&render_software(&r, Some("FIRE"), true)).unwrap();
        assert_eq!(j["items"].as_array().unwrap().len(), 1);
        assert_eq!(j["items"][0]["publisher"], "Mozilla");
        r.reported_at = None;
        assert_eq!(
            render_software(&r, None, false),
            "The Agent has never reported a software list."
        );
        let j: Value = serde_json::from_str(&render_software(&r, None, true)).unwrap();
        assert!(j["reported_at"].is_null());
    }

    #[test]
    fn durations_and_sizes() {
        assert_eq!(parse_duration("7d").unwrap(), chrono::Duration::days(7));
        assert_eq!(
            parse_duration("90m").unwrap(),
            chrono::Duration::minutes(90)
        );
        assert!(parse_duration("7").is_err());
        assert!(parse_duration("0h").is_err());
        assert!(parse_duration("").is_err());
        assert_eq!(bytes(512), "512 B");
        assert_eq!(bytes(1536), "1.5 KiB");
        assert_eq!(bytes(16 * 1024 * 1024 * 1024), "16.0 GiB");
    }

    #[test]
    fn install_winget_results_and_history() {
        use valencermm_proto::common::v1::SoftwareInstallResultKind as K;
        let record = |kind: K| SoftwareInstallRecord {
            status: SoftwareInstallStatus::Finished as i32,
            action: SoftwareInstallAction::BootstrapWinget as i32,
            results: vec![SoftwareInstallResult {
                winget_id: "winget".into(),
                kind: kind as i32,
                ..Default::default()
            }],
            ..Default::default()
        };
        for (kind, text, succeeded) in [
            (K::Installed, "installed", true),
            (K::AlreadyAvailable, "already available", true),
            (
                K::NotSupported,
                "not supported on this Windows version",
                false,
            ),
            (K::Failed, "failed", false),
            (K::TimedOut, "timed out", false),
            (K::Cancelled, "cancelled", false),
        ] {
            let r = record(kind);
            assert_eq!(
                software_install_result_text(&r.results[0], false),
                format!("winget: {text}")
            );
            assert_eq!(software_install_succeeded(&r), succeeded, "{text}");
        }
        assert!(render_software_installs(&[record(K::Installed)], false).contains("install winget"));
    }

    #[test]
    fn install_winget_across_an_environment() {
        use valencermm_proto::common::v1::SoftwareInstallResultKind as K;
        use BootstrapEnd::{Ended, Refused};
        use SoftwareInstallStatus as S;
        let record = |host: &str, status: S, kind: Option<K>| SoftwareInstallRecord {
            id: format!("id-{host}"),
            endpoint_hostname: host.into(),
            status: status as i32,
            action: SoftwareInstallAction::BootstrapWinget as i32,
            results: kind
                .map(|k| SoftwareInstallResult {
                    winget_id: "winget".into(),
                    kind: k as i32,
                    error_tail: if k == K::Failed { "one\ntwo" } else { "" }.into(),
                    ..Default::default()
                })
                .into_iter()
                .collect(),
            ..Default::default()
        };
        let cells = |table: &str| -> Vec<Vec<String>> {
            table
                .lines()
                .skip(1)
                .map(|l| {
                    l.split("  ")
                        .map(str::trim)
                        .filter(|c| !c.is_empty())
                        .map(String::from)
                        .collect()
                })
                .collect()
        };
        let lost = ["ep-9".to_string()];

        let waiting = record("a", S::Waiting, None);
        assert!(software_install_accepted(&waiting) && software_install_unfinished(&waiting));
        let old = record("b", S::AgentTooOld, None);
        assert!(!software_install_accepted(&old) && !software_install_unfinished(&old));
        let requested = [waiting, old.clone()];
        assert_eq!(
            cells(&render_environment_software_installs(
                &requested,
                &[],
                &lost,
                false
            )),
            [
                vec!["a", "waiting for its turn", "id-a"],
                vec!["b", "Agent too old"],
                vec!["ep-9", "access to the Environment was lost"],
            ]
        );
        let history = render_software_installs(&requested, false);
        assert!(history.contains("waiting for its turn") && history.contains("Agent too old"));

        let there = || (record("a", S::Finished, Some(K::AlreadyAvailable)), Ended);
        let new = || (record("c", S::Finished, Some(K::Installed)), Ended);
        let skipped = || (old.clone(), Refused);
        let (table, ok) = render_environment_bootstrap(&[there(), skipped(), new()], &[], false);
        assert_eq!(
            cells(&table),
            [
                vec!["a", "already available", "id-a"],
                vec!["b", "Agent too old"],
                vec!["c", "installed", "id-c"],
            ]
        );
        assert!(ok);
        // Nothing accepted, or no Endpoints.
        assert!(render_environment_bootstrap(&[skipped()], &[], false).1);
        assert!(render_environment_bootstrap(&[], &[], false).1);

        let (table, ok) = render_environment_bootstrap(
            &[
                there(),
                (record("d", S::Finished, Some(K::NotSupported)), Ended),
                (record("e", S::Finished, Some(K::Failed)), Ended),
                (record("f", S::SkippedOffline, None), Ended),
            ],
            &lost,
            false,
        );
        assert_eq!(
            cells(&table),
            [
                vec!["a", "already available", "id-a"],
                vec!["d", "not supported on this Windows version", "id-d"],
                vec!["e", "failed; one; two", "id-e"],
                vec!["f", "skipped (offline)", "id-f"],
                vec!["ep-9", "access to the Environment was lost"],
            ]
        );
        assert!(!ok);
        for bad in [
            record("d", S::Finished, Some(K::NotSupported)),
            record("e", S::Finished, Some(K::Failed)),
            record("f", S::SkippedOffline, None),
            record("g", S::Finished, Some(K::Cancelled)),
            record("h", S::Lost, None),
        ] {
            assert!(!render_environment_bootstrap(&[there(), (bad, Ended)], &[], false).1);
        }
        assert!(!render_environment_bootstrap(&[there()], &lost, false).1);
        let (json, _) = render_environment_bootstrap(&[there()], &lost, true);
        let json: Value = serde_json::from_str(&json).unwrap();
        assert_eq!(json.as_array().map(Vec::len), Some(2));
    }

    #[test]
    fn software_install_wait_decision_and_text() {
        use valencermm_proto::common::v1::SoftwareInstallResultKind as K;
        let record = |status: SoftwareInstallStatus, kinds: &[K]| SoftwareInstallRecord {
            status: status as i32,
            results: kinds
                .iter()
                .map(|k| SoftwareInstallResult {
                    winget_id: "A.A".into(),
                    kind: *k as i32,
                    hresult: (*k == K::Failed).then_some(-1978335212),
                    reboot_required: *k == K::Installed,
                    error_tail: String::new(),
                })
                .collect(),
            ..Default::default()
        };
        let finished = SoftwareInstallStatus::Finished;
        assert!(software_install_succeeded(&record(
            finished,
            &[K::Installed, K::Upgraded, K::AlreadyUpToDate]
        )));
        assert!(not_an_uninstall(&record(finished, &[])));
        // Uninstall: not installed is not a failure.
        assert!(software_install_succeeded(&record(
            finished,
            &[K::Uninstalled, K::NotInstalled]
        )));
        for bad in [K::NotFound, K::Failed, K::TimedOut, K::Cancelled] {
            assert!(!software_install_succeeded(&record(
                finished,
                &[K::Uninstalled, K::NotInstalled, bad]
            )));
        }
        // Held is not a failure, also when nothing else ran.
        assert!(software_install_succeeded(&record(finished, &[K::Held])));
        assert!(software_install_succeeded(&record(
            finished,
            &[K::Installed, K::Held]
        )));
        assert!(
            software_install_result_text(&record(finished, &[K::Held]).results[0], false)
                .contains("held")
        );
        // Pinned installs: four new labels; failures stay failures.
        for (kind, label) in [
            (K::AlreadyInstalled, "already installed"),
            (K::RefusedOlder, "refused (older than installed)"),
            (K::VersionNotComparable, "version not comparable"),
            (K::VersionNotFound, "version not found"),
        ] {
            let r = record(finished, &[kind]);
            assert!(software_install_result_text(&r.results[0], false).contains(label));
            assert_eq!(
                software_install_succeeded(&r),
                kind != K::VersionNotFound,
                "{label}"
            );
        }
        let mut pinned = record(finished, &[K::Installed]);
        pinned.version = Some("2.45.0".into());
        assert!(render_software_installs(&[pinned], false).contains("2.45.0"));
        let mut uninstall = record(finished, &[K::NotInstalled]);
        uninstall.action = SoftwareInstallAction::Uninstall as i32;
        let table =
            render_software_installs(&[uninstall, record(finished, &[K::Installed])], false);
        let lines: Vec<&str> = table.lines().collect();
        assert!(lines[0].contains("action"), "{table}");
        assert!(lines[1].contains("uninstall") && lines[1].contains("not installed"));
        assert!(lines[2].contains("install") && !lines[2].contains("uninstall"));
        for bad in [
            K::NotFound,
            K::Failed,
            K::TimedOut,
            K::Removed,
            K::Cancelled,
        ] {
            assert!(!software_install_succeeded(&record(
                finished,
                &[K::Installed, bad]
            )));
        }
        use SoftwareInstallStatus as S;
        for refused in [
            S::Running,
            S::SkippedOffline,
            S::NotAvailable,
            S::RejectedBusy,
            S::NothingToInstall,
            S::Lost,
        ] {
            assert!(!software_install_succeeded(&record(
                refused,
                &[K::Installed]
            )));
        }
        let mut started = record(S::Running, &[]);
        started.id = "i-1".into();
        started.endpoint_hostname = "web-01".into();
        let mut busy = record(S::RejectedBusy, &[]);
        busy.endpoint_hostname = "web-02".into();
        let table = render_environment_software_installs(&[started, busy], &[], &[], false);
        let lines: Vec<&str> = table.lines().collect();
        assert_eq!(lines.len(), 3, "{table}");
        assert!(lines[0].contains("Endpoint") && lines[0].contains("Install id"));
        assert!(lines[1].contains("web-01") && lines[1].contains("started"));
        assert!(lines[1].contains("i-1"));
        assert!(lines[2].contains("web-02") && lines[2].contains("rejected (busy)"));
        assert!(!lines[2].contains("i-1"));
        // Uninstall records read the same way.
        let mut started = record(S::Running, &[]);
        started.action = SoftwareInstallAction::Uninstall as i32;
        started.id = "u-1".into();
        started.endpoint_hostname = "web-01".into();
        let mut refused = record(S::NotAvailable, &[]);
        refused.action = SoftwareInstallAction::Uninstall as i32;
        refused.endpoint_hostname = "web-02".into();
        let table = render_environment_software_installs(&[started, refused], &[], &[], false);
        let lines: Vec<&str> = table.lines().collect();
        assert!(
            lines[1].contains("started") && lines[1].contains("u-1"),
            "{table}"
        );
        assert!(lines[2].contains("not available") && !lines[2].contains("u-1"));
        assert!(software_install_accepted(&record(S::Running, &[])));
        assert!(!software_install_accepted(&record(S::RejectedBusy, &[])));
        let text = render_software_install(&record(finished, &[K::Installed, K::Failed]), false);
        assert!(text.contains("A.A: installed, reboot required"), "{text}");
        assert!(text.contains("A.A: failed (HRESULT 0x8A150014)"), "{text}");
        // A Linux record: already installed, the manager, and a failure's error lines.
        let mut linux = record(
            finished,
            &[
                K::AlreadyUpToDate,
                K::Failed,
                K::Busy,
                K::RefusedProtected,
                K::RefusedDependents,
            ],
        );
        linux.package_manager = Some("apt".into());
        linux.results[1].error_tail = "E: Sub-process failed\nE: bang".into();
        let text = render_software_install(&linux, false);
        assert!(text.contains("A.A: already installed"), "{text}");
        assert!(text.contains("A.A: busy"), "{text}");
        assert!(text.contains("A.A: refused: protected"), "{text}");
        assert!(
            text.contains("A.A: refused: would change other packages"),
            "{text}"
        );
        assert!(text.contains("\n  E: bang"), "{text}");
        assert!(text.contains("package manager  apt"), "{text}");
        assert!(render_software_install(&linux, true).contains("\"package_manager\": \"apt\""));
        assert!(!software_install_succeeded(&linux));
        linux.results.truncate(1);
        assert!(software_install_succeeded(&linux));
        for kind in [K::RefusedProtected, K::RefusedDependents] {
            linux.results[0].kind = kind as i32;
            assert!(!software_install_succeeded(&linux));
        }
        linux.results[0].kind = K::AlreadyUpToDate as i32;
        let mut cancelled = record(S::Running, &[K::Installed, K::Cancelled]);
        cancelled.cancelled_by = Some("ann".into());
        cancelled.cancelled_at = Some(prost_types::Timestamp {
            seconds: 1_700_000_000,
            nanos: 0,
        });
        let text = render_software_install(&cancelled, false);
        assert!(
            text.contains("cancel requested by ann at 2023-11-14"),
            "{text}"
        );
        assert!(text.contains("A.A: cancelled"), "{text}");
        cancelled.status = finished as i32;
        let text = render_software_install(&cancelled, false);
        assert!(text.contains("cancelled by ann at 2023-11-14"), "{text}");
        cancelled.status = S::Lost as i32;
        let text = render_software_install(&cancelled, false);
        assert!(
            text.contains("cancel was requested by ann at 2023-11-14"),
            "{text}"
        );
        assert!(!text.contains("cancelled by ann"), "{text}");
    }

    #[test]
    fn software_upgrade_table_json_and_empty_selection() {
        use SoftwareInstallStatus as S;
        let install = |host: &str, status: S| SoftwareInstallRecord {
            id: format!("id-{host}"),
            endpoint_hostname: host.into(),
            status: status as i32,
            ..Default::default()
        };
        let r = UpgradeSoftwareResponse {
            installs: vec![
                install("a", S::Running),
                install("b", S::SkippedOffline),
                install("c", S::RejectedBusy),
                install("d", S::NotAvailable),
                install("e", S::Finished),
            ],
            refused_endpoint_ids: vec!["0198".into()],
            ..Default::default()
        };
        let want = [
            ["a", "started", "id-a"],
            ["b", "skipped (offline)", ""],
            ["c", "rejected (busy)", ""],
            ["d", "not available", ""],
            ["e", "held", ""],
            ["0198", "refused (no access or deleted)", ""],
        ];
        let table = render_software_upgrade("Git.Git", &r, false);
        assert_eq!(table.lines().count(), 1 + want.len(), "{table}");
        for (line, want) in table.lines().skip(1).zip(want) {
            let words: Vec<&str> = line.split_whitespace().collect();
            assert_eq!(words.join(" "), want.join(" ").trim_end());
        }
        let json: Vec<Value> =
            serde_json::from_str(&render_software_upgrade("Git.Git", &r, true)).unwrap();
        assert_eq!(json.len(), want.len());
        for (row, want) in json.iter().zip(want) {
            assert_eq!(
                [&row["Endpoint"], &row["Outcome"], &row["Install_id"]],
                want
            );
        }
        let none = UpgradeSoftwareResponse::default();
        assert_eq!(
            render_software_upgrade("Git.Git", &none, false),
            "No Endpoint in reach lists Git.Git as a Software update."
        );
        assert_eq!(render_software_upgrade("Git.Git", &none, true), "[]");
    }

    #[test]
    fn a_too_large_list_is_warned_about_beside_each_list() {
        let at = |seconds| Some(prost_types::Timestamp { seconds, nanos: 0 });
        let date = "2026-01-01 00:00:00Z";
        for (limit, name, what) in [
            (ListLimit::AgentSize, "agent_size", "send (over 1 MiB)"),
            (
                ListLimit::ServerEntries,
                "server_entries",
                "store (over 20,000 entries)",
            ),
        ] {
            let warning = format!("The Agent's last list was too large to {what}.");
            let dated = format!("{warning} This one is from {date}.");
            let too_large = Some(TooLargeList {
                limit: limit as i32,
                reported_at: at(1_767_225_600),
            });
            let key = serde_json::json!({"limit": name, "reported_at": date});

            let mut pending = ListPendingUpdatesResponse {
                too_large,
                ..Default::default()
            };
            assert_eq!(render_updates(&pending, false), warning);
            assert_eq!(render_updates(&pending, true), "[]");
            pending.updates = vec![Default::default()];
            assert!(render_updates(&pending, false).starts_with(&format!(
                "{warning} This one is from an earlier check.\nUpdate lists unknown\n"
            )));
            (pending.known, pending.refreshed_at) = (true, at(1_767_225_600));
            pending.updates.clear();
            assert_eq!(
                render_updates(&pending, false),
                format!("{dated}\nUpdate lists refreshed {date}\nNo pending Updates")
            );

            for state in [
                SoftwareUpdatesState::Unspecified,
                SoftwareUpdatesState::NotAvailable,
            ] {
                let updates = ListSoftwareUpdatesResponse {
                    state: state as i32,
                    too_large,
                    ..Default::default()
                };
                for macos in [false, true] {
                    assert_eq!(
                        render_software_updates(&updates, "web-01", macos, false),
                        warning
                    );
                }
            }
            let mut updates = ListSoftwareUpdatesResponse {
                state: SoftwareUpdatesState::Known as i32,
                collected_at: at(1_767_225_600),
                too_large,
                ..Default::default()
            };
            assert_eq!(
                render_software_updates(&updates, "web-01", false, false),
                format!("{dated}\nNo Software updates.")
            );
            let j: Value =
                serde_json::from_str(&render_software_updates(&updates, "web-01", false, true))
                    .unwrap();
            assert_eq!(j["too_large"], key);
            // A winget that is too old still shows.
            updates.winget = Some(WingetSetup {
                state: WingetState::TooOld as i32,
                version: "1.0".into(),
                supported: true,
                check_failed: false,
            });
            let text = render_software_updates(&updates, "web-01", false, false);
            assert!(text.starts_with("winget too old (version 1.0). Upgrade it with: "));
            assert!(text.contains(&dated));

            let mut software = ListInstalledSoftwareResponse {
                too_large,
                ..Default::default()
            };
            assert_eq!(render_software(&software, None, false), warning);
            software.reported_at = at(1_767_225_600);
            assert!(render_software(&software, None, false)
                .starts_with(&format!("{dated}\nSoftware list reported {date}\n")));
            let j: Value = serde_json::from_str(&render_software(&software, None, true)).unwrap();
            assert_eq!(j["too_large"], key);
            software.too_large = None;
            let j: Value = serde_json::from_str(&render_software(&software, None, true)).unwrap();
            assert!(j.as_object().unwrap()["too_large"].is_null());
        }
    }
}
