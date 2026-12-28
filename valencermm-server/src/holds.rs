//! Hold matching and validation: pure, the caller passes `now`.

use chrono::{DateTime, Utc};
use serde_json::json;
use sqlx::PgConnection;
use uuid::Uuid;
use valencermm_proto::operator::v1::{Hold, HoldOs};

use crate::audit;

fn at(t: &Option<prost_types::Timestamp>) -> Option<(i64, i32)> {
    t.as_ref().map(|t| (t.seconds, t.nanos))
}

/// Stores a validated Hold and its `create_hold` Audit entry, in the caller's transaction.
pub async fn insert(
    tx: &mut PgConnection,
    environment_id: Uuid,
    endpoint_id: Option<Uuid>,
    os: HoldOs,
    (pattern, note): (&str, &str),
    expires_at: Option<DateTime<Utc>>,
    created_by: &str,
) -> sqlx::Result<Uuid> {
    let id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO holds (id, environment_id, endpoint_id, os, match_pattern, note, expires_at, created_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(id)
    .bind(environment_id)
    .bind(endpoint_id)
    .bind(os as i32 as i16)
    .bind(pattern)
    .bind(note)
    .bind(expires_at)
    .bind(created_by)
    .execute(&mut *tx)
    .await?;
    audit::record(
        &mut *tx,
        audit::Entry {
            actor: created_by,
            action: audit::CREATE_HOLD,
            environment_id: Some(environment_id),
            target_id: Some(id),
            target_name: pattern,
            detail: match endpoint_id {
                Some(ep) => json!({ "endpoint_id": ep.to_string() }),
                None => json!({}),
            },
        },
    )
    .await?;
    Ok(id)
}

/// Not ended and not expired.
pub fn is_active(hold: &Hold, now: DateTime<Utc>) -> bool {
    hold.ended_at.is_none()
        && at(&hold.expires_at)
            .is_none_or(|e| e > (now.timestamp(), now.timestamp_subsec_nanos() as i32))
}

/// The active Hold that holds `install_key`: an Endpoint Hold before an Environment Hold, then
/// the earliest created. Every OS family is tried, as the Server does not know apt from dnf.
pub fn matching_hold<'a>(
    holds: &'a [Hold],
    install_key: &str,
    now: DateTime<Utc>,
) -> Option<&'a Hold> {
    holds
        .iter()
        .filter(|h| is_active(h, now) && matches(h, install_key))
        .min_by_key(|h| (h.endpoint_id.is_none(), at(&h.created_at)))
}

/// The active winget Hold on exactly `winget_id` (ASCII case-insensitive): an Endpoint Hold before
/// an Environment Hold, then the earliest created.
pub fn matching_winget_hold<'a>(
    holds: &'a [Hold],
    winget_id: &str,
    now: DateTime<Utc>,
) -> Option<&'a Hold> {
    holds
        .iter()
        .filter(|h| {
            h.os() == HoldOs::Winget
                && is_active(h, now)
                && h.r#match.eq_ignore_ascii_case(winget_id)
        })
        .min_by_key(|h| (h.endpoint_id.is_none(), at(&h.created_at)))
}

fn matches(hold: &Hold, install_key: &str) -> bool {
    match hold.os() {
        HoldOs::Winget => false,
        HoldOs::Windows => has_kb(install_key, &hold.r#match),
        _ => glob(hold.r#match.as_bytes(), install_key.as_bytes()),
    }
}

/// `*` any run, `?` one byte, the rest literal. Patterns are ASCII package names.
fn glob(p: &[u8], s: &[u8]) -> bool {
    let (mut pi, mut si, mut star) = (0, 0, None);
    while si < s.len() {
        if pi < p.len() && (p[pi] == b'?' || (p[pi] != b'*' && p[pi] == s[si])) {
            pi += 1;
            si += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star = Some((pi, si));
            pi += 1;
        } else if let Some((sp, ss)) = star {
            pi = sp + 1;
            si = ss + 1;
            star = Some((sp, ss + 1));
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|&c| c == b'*')
}

/// Whether `key` holds a `KB<digits>` token with the same whole digit run as `kb`.
fn has_kb(key: &str, kb: &str) -> bool {
    let b = key.as_bytes();
    (0..b.len().saturating_sub(1)).any(|i| {
        b[i..i + 2].eq_ignore_ascii_case(b"kb") && {
            let run = b[i + 2..].iter().take_while(|c| c.is_ascii_digit()).count();
            run > 0 && kb.get(2..) == key.get(i + 2..i + 2 + run)
        }
    })
}

/// Control characters, line/paragraph separators, default-ignorable characters
/// (bidi, zero-width, variation selectors, fillers, shorthand and musical format
/// controls, tags, unassigned U+FFF0 to U+FFF8), and two kinds that are not
/// default-ignorable: the blank Braille pattern U+2800 and the annotation
/// characters U+FFF9 to U+FFFB.
pub(crate) fn is_invisible(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{AD}' | '\u{34F}' | '\u{61C}' | '\u{115F}'..='\u{1160}' | '\u{17B4}'..='\u{17B5}' | '\u{180B}'..='\u{180F}' | '\u{200B}'..='\u{200F}' | '\u{2028}'..='\u{202E}' | '\u{2060}'..='\u{206F}' | '\u{2800}' | '\u{3164}' | '\u{FE00}'..='\u{FE0F}' | '\u{FEFF}' | '\u{FFA0}' | '\u{FFF0}'..='\u{FFFB}' | '\u{1BCA0}'..='\u{1BCA3}' | '\u{1D173}'..='\u{1D17A}' | '\u{E0000}'..='\u{E0FFF}')
}

/// The trimmed, normalised match and note, or why they are refused.
pub fn validate(
    os: HoldOs,
    pattern: &str,
    note: &str,
    expires_at: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
) -> Result<(String, String), &'static str> {
    let pattern = pattern.trim();
    let note = note.trim();
    let pattern = match os {
        HoldOs::Unspecified => return Err("os must be apt, dnf, windows or winget"),
        HoldOs::Winget => {
            if !crate::software_installs::valid_id(pattern) {
                return Err("a winget id must be 1 to 128 characters of letters, digits, . _ + -");
            }
            pattern.to_owned()
        }
        HoldOs::Windows => {
            let digits = pattern.get(2..).unwrap_or("");
            if !pattern.get(..2).unwrap_or("").eq_ignore_ascii_case("kb")
                || digits.is_empty()
                || !digits.bytes().all(|c| c.is_ascii_digit())
            {
                return Err("a Windows match must be a KB number such as KB5034441");
            }
            format!("KB{digits}")
        }
        _ if pattern.is_empty() => return Err("match must not be empty"),
        _ if pattern.chars().any(is_invisible) => {
            return Err("match must not contain control or invisible formatting characters")
        }
        _ => pattern.to_owned(),
    };
    if pattern.chars().count() > 200 {
        return Err("match must be at most 200 characters");
    }
    if note.is_empty() || note.contains(['\n', '\r']) {
        return Err("note must be one non-empty line");
    }
    if note.chars().any(is_invisible) {
        return Err("note must not contain control or invisible formatting characters");
    }
    if note.chars().count() > 500 {
        return Err("note must be at most 500 characters");
    }
    if expires_at.is_some_and(|e| e <= now) {
        return Err("expires_at is in the past");
    }
    Ok((pattern, note.to_owned()))
}

/// The trimmed Endpoint Tag, or why it is refused.
pub fn validate_tag(tag: &str) -> Result<String, &'static str> {
    let tag = tag.trim();
    if tag.is_empty() {
        return Err("tag must not be empty");
    }
    if tag.chars().any(is_invisible) {
        return Err("tag must not contain control or invisible formatting characters");
    }
    if tag.chars().count() > 32 {
        return Err("tag must be at most 32 characters");
    }
    Ok(tag.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn winget_holds_match_one_id_only() {
        let now = Utc::now();
        let holds = [
            hold(HoldOs::Winget, "Foo.Bar", false, 1),
            hold(HoldOs::Apt, "*", false, 1),
            hold(HoldOs::Windows, "KB1", false, 1),
        ];
        assert!(matching_winget_hold(&holds, "foo.bar", now).is_some());
        assert!(matching_winget_hold(&holds, "Foo.Baz", now).is_none());
        assert!(matching_winget_hold(&holds[1..], "Foo.Bar", now).is_none());
        assert!(matching_hold(&holds[..1], "Foo.Bar", now).is_none());
        let now_secs = now.timestamp();
        let mut expired = hold(HoldOs::Winget, "Foo.Bar", false, 1);
        expired.expires_at = Some(prost_types::Timestamp {
            seconds: now_secs - 5,
            nanos: 0,
        });
        assert!(matching_winget_hold(&[expired], "Foo.Bar", now).is_none());
        let ok = |m: &str| validate(HoldOs::Winget, m, "n", None, now).map(|(p, _)| p);
        assert_eq!(ok(" Mozilla.Firefox "), Ok("Mozilla.Firefox".into()));
        for bad in ["", &"a".repeat(129), "-x", "a b", "Foo.*"] {
            assert!(ok(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn tag_validation() {
        assert_eq!(validate_tag("  db "), Ok("db".into()));
        assert_eq!(validate_tag("kiosk"), Ok("kiosk".into()));
        assert_eq!(validate_tag("Zürich café"), Ok("Zürich café".into()));
        assert!(validate_tag(&"é".repeat(32)).is_ok());
        for bad in ["", "   ", &"a".repeat(33)] {
            assert!(validate_tag(bad).is_err(), "{bad:?}");
        }
        for c in [
            '\n', '\t', '\0', '\u{202E}', '\u{2066}', '\u{200B}', '\u{200D}', '\u{FEFF}',
        ] {
            assert!(validate_tag(&c.to_string()).is_err(), "{c:?}");
            assert!(validate_tag(&format!("a{c}b")).is_err(), "mid {c:?}");
        }
    }

    #[test]
    fn blank_and_annotation_characters_are_refused() {
        for c in [
            '\u{2800}',
            '\u{FFF0}',
            '\u{FFFB}',
            '\u{1BCA0}',
            '\u{1BCA3}',
            '\u{1D173}',
            '\u{1D17A}',
        ] {
            assert_eq!(
                check(&format!("a{c}b"), "n"),
                Err("match must not contain control or invisible formatting characters")
            );
            assert_eq!(
                check("m", &format!("a{c}b")),
                Err("note must not contain control or invisible formatting characters")
            );
            for tag in [c.to_string(), format!("a{c}b")] {
                assert_eq!(
                    validate_tag(&tag),
                    Err("tag must not contain control or invisible formatting characters")
                );
            }
        }
        for c in [
            '\u{27FF}',
            '\u{2801}',
            '\u{FFFC}',
            '\u{1BC9F}',
            '\u{1BCA4}',
            '\u{1D172}',
            '\u{1D17B}',
        ] {
            assert!(!is_invisible(c), "{c:?}");
        }
    }

    fn hold(os: HoldOs, m: &str, endpoint: bool, created: i64) -> Hold {
        Hold {
            os: os as i32,
            r#match: m.into(),
            endpoint_id: endpoint.then(|| "e".into()),
            created_at: Some(prost_types::Timestamp {
                seconds: created,
                nanos: 0,
            }),
            ..Default::default()
        }
    }

    fn check(m: &str, n: &str) -> Result<(String, String), &'static str> {
        validate(HoldOs::Apt, m, n, None, now())
    }

    #[test]
    fn match_and_note_length_limits() {
        assert!(check(&"a".repeat(200), "n").is_ok());
        assert!(check(&"a".repeat(201), "n").is_err());
        assert!(check("m", &"é".repeat(500)).is_ok());
        assert!(check("m", &format!("  {}  ", "a".repeat(500))).is_ok());
        assert!(check("m", &"a".repeat(501)).is_err());
    }

    #[test]
    fn control_characters_are_refused() {
        assert!(check("m", "a\x1b[31mb").is_err());
        assert!(check("m", "a\tb").is_err());
        assert!(check("m", "a\0b").is_err());
        assert!(check("a\x1bb", "n").is_err());
    }

    #[test]
    fn invisible_formatting_characters_are_refused() {
        for c in [
            '\u{61C}',
            '\u{180E}',
            '\u{200B}',
            '\u{200F}',
            '\u{202A}',
            '\u{202E}',
            '\u{2060}',
            '\u{2066}',
            '\u{2069}',
            '\u{206F}',
            '\u{FEFF}',
            '\u{2028}',
            '\u{2029}',
            '\u{AD}',
            '\u{34F}',
            '\u{115F}',
            '\u{1160}',
            '\u{17B4}',
            '\u{17B5}',
            '\u{180B}',
            '\u{180F}',
            '\u{3164}',
            '\u{FE00}',
            '\u{FE0F}',
            '\u{FFA0}',
            '\u{E0000}',
            '\u{E0041}',
            '\u{E007F}',
            '\u{E0FFF}',
        ] {
            assert_eq!(
                check(&format!("a{c}b"), "n"),
                Err("match must not contain control or invisible formatting characters")
            );
            assert_eq!(
                check("m", &format!("a{c}b")),
                Err("note must not contain control or invisible formatting characters")
            );
        }
        assert!(check("caf\u{e9}", "caf\u{e9}").is_ok());
    }

    #[test]
    fn ordinary_text_is_accepted() {
        for m in ["openssl", "libssl1.1", "g++-12"] {
            assert!(check(m, "caf\u{e9} 日本語 — ok, (see #5)").is_ok());
        }
        assert!(validate(HoldOs::Windows, "KB5034441", "n", None, now()).is_ok());
    }

    fn now() -> DateTime<Utc> {
        DateTime::from_timestamp(1000, 0).unwrap()
    }

    fn held(os: HoldOs, m: &str, key: &str) -> bool {
        matching_hold(&[hold(os, m, false, 1)], key, now()).is_some()
    }

    #[test]
    fn globs_are_whole_key_and_case_sensitive() {
        assert!(held(HoldOs::Apt, "openssl", "openssl"));
        assert!(!held(HoldOs::Apt, "openssl", "openssl-dev"));
        assert!(!held(HoldOs::Apt, "ssl", "openssl"));
        assert!(held(HoldOs::Dnf, "open*", "openssl"));
        assert!(held(HoldOs::Dnf, "*ssl*", "openssl-dev"));
        assert!(held(HoldOs::Apt, "openss?", "openssl"));
        assert!(!held(HoldOs::Apt, "openss?", "openss"));
        assert!(!held(HoldOs::Apt, "OpenSSL", "openssl"));
        assert!(held(HoldOs::Apt, "a*b*c", "aXbYbZc"));
    }

    #[test]
    fn kb_numbers_match_whole_digit_runs() {
        assert!(held(HoldOs::Windows, "KB5034441", "KB5034441"));
        assert!(held(HoldOs::Windows, "KB5034441", "kb5034441"));
        assert!(held(
            HoldOs::Windows,
            "KB5034441",
            "2024-01 Update (KB5034441)"
        ));
        assert!(!held(HoldOs::Windows, "KB123", "KB1234"));
        assert!(!held(HoldOs::Windows, "KB1234", "KB123"));
    }

    #[test]
    fn expired_and_removed_holds_do_not_match() {
        let mut h = hold(HoldOs::Apt, "*", false, 1);
        h.expires_at = Some(prost_types::Timestamp {
            seconds: 999,
            nanos: 0,
        });
        assert!(matching_hold(&[h.clone()], "x", now()).is_none());
        h.expires_at = None;
        assert!(matching_hold(&[h.clone()], "x", now()).is_some());
        h.ended_at = h.created_at;
        assert!(matching_hold(&[h], "x", now()).is_none());
    }

    #[test]
    fn endpoint_holds_win_then_the_earliest() {
        let hs = [
            hold(HoldOs::Apt, "a*", false, 1),
            hold(HoldOs::Apt, "ab*", true, 9),
            hold(HoldOs::Apt, "abc", true, 5),
        ];
        assert_eq!(matching_hold(&hs, "abc", now()).unwrap().r#match, "abc");
    }

    #[test]
    fn validation_rules() {
        let ok = |os, m, n, e| validate(os, m, n, e, now());
        assert_eq!(
            ok(HoldOs::Windows, " kb12 ", " why ", None),
            Ok(("KB12".into(), "why".into()))
        );
        assert!(ok(HoldOs::Apt, "  ", "n", None).is_err());
        assert!(ok(HoldOs::Windows, "5034441", "n", None).is_err());
        assert!(ok(HoldOs::Windows, "KB", "n", None).is_err());
        assert!(ok(HoldOs::Windows, "KB12x", "n", None).is_err());
        assert!(ok(HoldOs::Apt, "a", " ", None).is_err());
        assert!(ok(HoldOs::Apt, "a", "a\nb", None).is_err());
        assert!(ok(HoldOs::Apt, "a", "n", DateTime::from_timestamp(999, 0)).is_err());
        assert!(ok(HoldOs::Unspecified, "a", "n", None).is_err());
    }
}
