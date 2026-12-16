//! The current guest plan, validated once before review or approval.
use super::command::{Selection, validate_chat, validate_path};
use crate::controller::Result;
use oblivion_share::Manifest;
pub use oblivion_share::control::SourceMetadata;
use oblivion_transfer::Entry;
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Write};

#[derive(Deserialize)]
#[serde(untagged)]
pub(super) enum Reply {
    Reviewed(Review),
    Rejected(Rejection),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Rejection {
    version: u8,
    request_id: Option<String>,
    ok: bool,
    error: String,
}

#[derive(Debug)]
pub(super) enum Conflict {
    RequiredFile,
    RequiredConversation,
}

impl std::fmt::Display for Conflict {
    fn fmt(&self, output: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        output.write_str(match self {
            Self::RequiredFile => {
                "A selected conversation requires a file omitted by this selection."
            }
            Self::RequiredConversation => {
                "A selected conversation requires saved context from an excluded conversation."
            }
        })
    }
}

impl std::error::Error for Conflict {}

pub(super) fn validate_reply(reply: Reply, request: &str) -> Result<(Review, Manifest)> {
    match reply {
        Reply::Reviewed(mut review) => {
            let manifest = validate_review(&mut review, request)?;
            Ok((review, manifest))
        }
        Reply::Rejected(reply) => {
            if reply.version == 1 && !reply.ok && reply.request_id.as_deref() == Some(request) {
                let conflict = match reply.error.as_str() {
                    "share_native_dependency_not_selected" => Some(Conflict::RequiredFile),
                    "share_excluded_chat_required" => Some(Conflict::RequiredConversation),
                    _ => None,
                };
                if let Some(conflict) = conflict {
                    return Err(conflict.into());
                }
            }
            if reply.version == 1
                && !reply.ok
                && reply.request_id.as_deref() == Some(request)
                && unreadable_conversation(&reply.error)
            {
                return Err(format!(
                    "A saved conversation in this Safe could not be read, so nothing was shared. Your Safe is unchanged. Turn off Include conversations, or add --no-chats, to share only files. ({})",
                    reply.error
                )
                .into());
            }
            if reply.version == 1
                && !reply.ok
                && reply.request_id.as_deref() == Some(request)
                && reply.error == "share_path_not_found"
            {
                return Err("A path chosen with --path is not in this Safe. Run oblivion files list --safe SAFE to see its files, then choose an existing path under workspace or imports. Nothing was shared.".into());
            }
            if reply.version == 1
                && !reply.ok
                && reply.request_id.as_deref() == Some(request)
                && code(&reply.error)
            {
                return Err(format!(
                    "The Safe could not prepare this Share selection ({})",
                    reply.error
                )
                .into());
            }
            Err("The Safe could not prepare this Share selection".into())
        }
    }
}

/// A guest reason that can be shown as it is.
fn code(error: &str) -> bool {
    !error.is_empty()
        && error.len() <= 80
        && error
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte == b'_')
}

/// The agents' own conversation files are read as they are. A conversation
/// that cannot be read is left out and named in review; it stops the whole
/// Share only when chosen with --chat, or when an agent's saved conversations
/// cannot be listed at all. Files alone can still be shared.
fn unreadable_conversation(error: &str) -> bool {
    code(error)
        && !error.starts_with("share_")
        && ["native", "codex", "claude", "opencode"]
            .iter()
            .any(|source| error.contains(source))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Review {
    pub version: u8,
    pub request_id: String,
    pub manifest: Vec<Entry>,
    pub manifest_sha256: String,
    pub plan_sha256: String,
    pub bytes: u64,
    pub chats: Vec<Chat>,
    pub omitted: BTreeMap<String, u64>,
    pub warnings: Vec<Warning>,
    pub warning_count: u64,
    pub scan: Scan,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Chat {
    pub id: String,
    pub agent: Agent,
    pub title: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Agent {
    Codex,
    Claude,
    #[serde(rename = "opencode2")]
    OpenCode,
}

impl Agent {
    fn label(&self) -> &'static str {
        match self {
            Self::Codex => "Codex",
            Self::Claude => "Claude Code",
            Self::OpenCode => "OpenCode 2",
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Warning {
    pub reason: String,
    pub path: Option<String>,
    pub chat_id: Option<String>,
    pub included: bool,
    pub default_excluded: Option<bool>,
    /// Only for a conversation left out because it cannot be read: whose it
    /// is, its title when it can be shown, and why.
    pub agent: Option<Agent>,
    pub title: Option<String>,
    pub error: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scan {
    pub files_bytes: u64,
    pub history_bytes: u64,
    pub limit_per_kind: u64,
    pub partial_files: u64,
    pub best_effort: bool,
}

/// A person can read a few hundred lines. A longer selection, such as one with
/// installed packages, is listed down to the deepest level that still fits;
/// each folder there states how much it holds.
const LISTED_ENTRIES: usize = 300;

fn listed_depth(manifest: &Manifest) -> Option<usize> {
    let mut levels = Vec::<usize>::new();
    for entry in manifest.entries() {
        let depth = entry.path().matches('/').count();
        levels.resize(levels.len().max(depth + 1), 0);
        levels[depth] += 1;
    }
    if manifest.entries().len() <= LISTED_ENTRIES {
        return None;
    }
    let mut total = 0;
    let fitting = levels.iter().take_while(|count| {
        total += **count;
        total <= LISTED_ENTRIES
    });
    Some(fitting.count().saturating_sub(1))
}

pub fn show_review(
    output: &mut impl Write,
    title: &str,
    review: &Review,
    manifest: &Manifest,
) -> Result<()> {
    writeln!(
        output,
        "{} · {} entries · {} bytes · {} conversations",
        crate::file_review::shown(title),
        manifest.entries().len(),
        review.bytes,
        review.chats.len()
    )?;
    let deepest = listed_depth(manifest);
    let mut inside = BTreeMap::<&str, usize>::new();
    if let Some(deepest) = deepest {
        for entry in manifest.entries() {
            if let Some((end, _)) = entry.path().match_indices('/').nth(deepest) {
                *inside.entry(&entry.path()[..end]).or_default() += 1;
            }
        }
    }
    for (index, entry) in manifest.entries().iter().enumerate() {
        if deepest.is_some_and(|deepest| entry.path().matches('/').count() > deepest) {
            continue;
        }
        let number = if selectable_path(entry.path()) {
            format!("F {}", index + 1)
        } else {
            "   ".into()
        };
        writeln!(
            output,
            "  {number} · {:?}{}{}",
            entry.path(),
            if matches!(entry, Entry::Directory { .. }) {
                "/"
            } else {
                ""
            },
            inside
                .get(entry.path())
                .map(|count| format!(" · {count} more inside"))
                .unwrap_or_default()
        )?;
    }
    if deepest.is_some() {
        writeln!(
            output,
            "  Deeper files and folders are counted, not listed. Leave one out with --exclude PATH."
        )?;
    }
    for (index, chat) in review.chats.iter().enumerate() {
        writeln!(
            output,
            "  C {} · {} · {:?} ({})",
            index + 1,
            chat.agent.label(),
            chat.title.as_deref().unwrap_or("Untitled conversation"),
            chat.id,
        )?;
    }
    for (kind, count) in &review.omitted {
        writeln!(output, "  Left out: {}", omitted(kind, *count))?;
    }
    for warning in &review.warnings {
        if let (Some(agent), Some(chat), Some(error)) =
            (&warning.agent, &warning.chat_id, &warning.error)
        {
            writeln!(
                output,
                "  {} conversation {}({chat}) cannot be shared and is left out ({error}).",
                agent.label(),
                warning
                    .title
                    .as_ref()
                    .map(|title| format!("{title:?} "))
                    .unwrap_or_default(),
            )?;
            continue;
        }
        writeln!(
            output,
            "  {}: {:?} · {}",
            warning_label(&warning.reason),
            warning
                .path
                .as_deref()
                .or(warning.chat_id.as_deref())
                .unwrap_or("selection"),
            if warning.included {
                "included"
            } else {
                "excluded"
            }
        )?;
    }
    if review.scan.partial_files > 0 {
        writeln!(
            output,
            "  Files only partly searched for secrets: {}. The search reads the first 64 KB of each file, 64 MB in all.",
            review.scan.partial_files
        )?;
    }
    if review.warning_count > review.warnings.len() as u64 {
        return Err("Too many Share warnings to review; narrow the selection".into());
    }
    Ok(())
}

/// What a review warning means, for a person. Reasons are validated with
/// the review, so every one shown has a label here.
fn warning_label(reason: &str) -> &str {
    match reason {
        "credential_store_excluded" => "Saved logins, never shared",
        "invalid_name_excluded" => "Name that cannot be shared",
        "unsupported_entry_excluded" => "Link or special file that cannot be shared",
        "potential_secret" => "May contain a password or key",
        "partial_content_scan" => "Only partly searched for secrets",
        "native_history_dependency_included" => "Required saved context from a parent conversation",
        other => other,
    }
}

fn selectable_path(path: &str) -> bool {
    matches!(path.split('/').next(), Some("workspace" | "imports"))
}

pub(super) fn exclude(
    value: &str,
    selection: &mut Selection,
    manifest: &Manifest,
    review: &Review,
) -> Option<usize> {
    let mut words = value.split_ascii_whitespace();
    let (target, paths) = match words.next()? {
        "F" | "f" => (&mut selection.exclude_paths, true),
        "C" | "c" => (&mut selection.exclude_chats, false),
        _ => return None,
    };
    let requested = words
        .map(|word| {
            let index = word.parse::<usize>().ok()?.checked_sub(1)?;
            if paths {
                let path = manifest.entries().get(index)?.path();
                return selectable_path(path).then_some(path);
            }
            review.chats.get(index).map(|chat| chat.id.as_str())
        })
        .collect::<Option<BTreeSet<_>>>()?;
    if requested.is_empty() {
        return None;
    }
    let added = requested
        .into_iter()
        .filter(|value| !target.iter().any(|entry| entry == value))
        .map(str::to_owned)
        .collect::<Vec<_>>();
    let count = added.len();
    target.extend(added);
    Some(count)
}

pub fn validate_review(review: &mut Review, request: &str) -> io::Result<Manifest> {
    let hash = |value: &str| {
        value.len() == 64
            && value
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    };
    if review.version != 1
        || review.request_id != request
        || !hash(&review.plan_sha256)
        || review.chats.len() > 2048
        || review
            .chats
            .iter()
            .map(|chat| &chat.id)
            .collect::<BTreeSet<_>>()
            .len()
            != review.chats.len()
        || review.warnings.len() > 512
        || review.warning_count < review.warnings.len() as u64
        || review.omitted.len() > 64
        || !review.scan.best_effort
        || review.scan.limit_per_kind != 64 * 1024 * 1024
        || review.scan.partial_files > review.manifest.len() as u64
        || review.scan.files_bytes > review.scan.limit_per_kind
        || review.scan.history_bytes > review.scan.limit_per_kind
    {
        return Err(io::Error::other("invalid_share_review"));
    }
    let unsafe_title = |title: &Option<String>| {
        title.as_ref().is_some_and(|title| {
            title.trim().is_empty() || title.len() > 256 || title.chars().any(|character|
                character.is_control() || matches!(character, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}'))
        })
    };
    for chat in &review.chats {
        validate_chat(&chat.id)?;
        if unsafe_title(&chat.title) {
            return Err(io::Error::other("invalid_share_chat_title"));
        }
    }
    for kind in review.omitted.keys() {
        if kind.len() > 64
            || kind.is_empty()
            || !kind
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte == b'_')
        {
            return Err(io::Error::other("invalid_share_review"));
        }
    }
    for warning in &review.warnings {
        if !matches!(
            warning.reason.as_str(),
            "credential_store_excluded"
                | "invalid_name_excluded"
                | "unsupported_entry_excluded"
                | "potential_secret"
                | "partial_content_scan"
                | "native_history_dependency_included"
                | "unreadable_chat_excluded"
        ) || warning.path.is_some() == warning.chat_id.is_some()
            || warning.default_excluded.is_some_and(|value| !value)
            || warning.reason == "native_history_dependency_included"
                && (warning.chat_id.is_none()
                    || !warning.included
                    || warning.default_excluded.is_some())
            || if warning.reason == "unreadable_chat_excluded" {
                warning.chat_id.is_none()
                    || warning.included
                    || warning.default_excluded.is_some()
                    || warning.agent.is_none()
                    || !warning.error.as_deref().is_some_and(code)
                    || unsafe_title(&warning.title)
            } else {
                warning.agent.is_some() || warning.title.is_some() || warning.error.is_some()
            }
        {
            return Err(io::Error::other("invalid_share_warning"));
        }
        if let Some(path) = &warning.path {
            validate_path(path)?;
        }
        if let Some(chat) = &warning.chat_id {
            validate_chat(chat)?;
        }
    }
    let manifest = Manifest::new(
        std::mem::take(&mut review.manifest),
        oblivion_transfer::share::LIMITS,
    )?;
    oblivion_transfer::share::validate_manifest(&manifest)?;
    if manifest.sha256() != review.manifest_sha256 || manifest.bytes() != review.bytes {
        return Err(io::Error::other("share_review_changed"));
    }
    Ok(manifest)
}

/// What a Share leaves out, in words, never the Safe's internal name (W-302).
fn omitted(kind: &str, count: u64) -> String {
    let (one, many, why) = match kind {
        "source_profile_configuration" => (
            "agent's settings",
            "agents' settings",
            " (sign-ins and provider settings are never shared)",
        ),
        "credentials" => ("sign-in file", "sign-in files", " (never shared)"),
        "symbolic_links" => ("symbolic link", "symbolic links", " (links are never shared)"),
        "opencode_unsettled_messages" => (
            "OpenCode message that had not finished",
            "OpenCode messages that had not finished",
            "",
        ),
        "opencode_fork_provenance" => (
            "OpenCode note of the conversation it was copied from",
            "OpenCode notes of the conversations they were copied from",
            "",
        ),
        "opencode_unselected_parent" => (
            "OpenCode conversation it was copied from, not selected",
            "OpenCode conversations they were copied from, not selected",
            "",
        ),
        _ => ("other item", "other items", ""),
    };
    format!("{count} {}{why}", if count == 1 { one } else { many })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rejected(request: &str, error: &str) -> String {
        let reply: Reply = serde_json::from_str(&format!(
            r#"{{"version":1,"request_id":"{request}","ok":false,"error":"{error}"}}"#
        ))
        .unwrap();
        validate_reply(reply, request).err().unwrap().to_string()
    }

    #[test]
    fn an_unreadable_conversation_says_how_to_share_only_files() {
        let request = "0".repeat(32);
        let error = rejected(&request, "unsupported_claude_format");
        assert!(
            error.contains("Turn off Include conversations, or add --no-chats")
                && error.ends_with("(unsupported_claude_format)"),
            "{error}"
        );
        assert!(rejected(&request, "native_history_incomplete_or_limit").contains("--no-chats"));
        // W-237: a Codex conversation chosen with --chat that cannot be read.
        for error in [
            "unsupported_codex_record",
            "codex_selected_rollout_missing",
            "invalid_codex_native_index",
            "unsupported_opencode_format",
        ] {
            assert!(
                rejected(&request, error)
                    .ends_with(&format!("--no-chats, to share only files. ({error})")),
                "{error}"
            );
        }
        assert_eq!(
            rejected(&request, "invalid_share_chat_selection"),
            "The Safe could not prepare this Share selection (invalid_share_chat_selection)"
        );
        assert_eq!(
            rejected(&request, "share_stage_unavailable"),
            "The Safe could not prepare this Share selection (share_stage_unavailable)"
        );
        assert_eq!(
            rejected(&request, "Forged\\u001b[2J"),
            "The Safe could not prepare this Share selection"
        );
        assert!(
            rejected(&request, "share_path_not_found")
                .starts_with("A path chosen with --path is not in this Safe.")
        );
    }
}
