//! Stage-65: **Global Spotlight Search & `nitrogen://` Deep Linking Indexer** (Powered by `N-DB`)!
//!
//! Enables flagship OS-wide instant search across both built-in system apps and 3rd-party `.app`s:
//! - Apps submit searchable records (`N7SpotlightItem`: title + keywords + `nitrogen://<app>/<route>`)
//!   scoped to `owner_pid` and mirrored into **`N-DB`** (`vfs::ndb`)!
//! - Strict **Deep Link Sanitizer (`parse_deep_link`)**: enforces `nitrogen://` scheme, rejects
//!   `..`, `\`, control bytes, and empty app IDs so malicious apps cannot inject path traversal!
//! - Case-insensitive relevance ranking (`exact prefix > title match > keyword match`) in pure
//!   zero-heap `#![no_std]` Rust!

use crate::security::policy::ProcessId;
use crate::sync::SpinLock;
use crate::vfs::ndb::NdbEngine;
use n7_abi::N7SpotlightItem;

pub const MAX_SPOTLIGHT_RECORDS: usize = 32;
pub const SPOTLIGHT_SCHEME: &str = "nitrogen://";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeepLinkError {
    InvalidScheme,
    MissingAppId,
    PathTraversalBlocked,
    InvalidChars,
}

/// Parsed, sanitized `nitrogen://<app>/<route>?<query>` deep link target!
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedDeepLink<'a> {
    pub app_id: &'a str,
    pub route: &'a str,
    pub query: &'a str,
}

/// Parses & strictly validates a `nitrogen://<app>/<route>?<query>` URI (blocks `..` & control chars!).
pub fn parse_deep_link(uri: &str) -> Result<ParsedDeepLink<'_>, DeepLinkError> {
    if !uri.starts_with(SPOTLIGHT_SCHEME) {
        return Err(DeepLinkError::InvalidScheme);
    }
    if uri.contains("..") || uri.contains('\\') {
        return Err(DeepLinkError::PathTraversalBlocked);
    }
    if uri.bytes().any(|b| b < 0x21 || b > 0x7E) {
        return Err(DeepLinkError::InvalidChars);
    }
    let rest = &uri[SPOTLIGHT_SCHEME.len()..];
    let (before_q, query) = match rest.find('?') {
        Some(pos) => (&rest[..pos], &rest[pos + 1..]),
        None => (rest, ""),
    };
    let (app_id, route) = match before_q.find('/') {
        Some(pos) => (&before_q[..pos], &before_q[pos + 1..]),
        None => (before_q, ""),
    };
    if app_id.is_empty() {
        return Err(DeepLinkError::MissingAppId);
    }
    Ok(ParsedDeepLink {
        app_id,
        route,
        query,
    })
}

#[derive(Debug, Clone, Copy)]
struct SpotlightSlot {
    active: bool,
    owner_pid: ProcessId,
    item: N7SpotlightItem,
}

impl SpotlightSlot {
    const fn empty() -> Self {
        Self {
            active: false,
            owner_pid: ProcessId(0),
            item: N7SpotlightItem::empty(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpotlightHit {
    pub owner_pid: ProcessId,
    pub score: u16,
    pub item: N7SpotlightItem,
}

/// Zero-heap OS-Wide Global Spotlight Search & Deep Link Indexer backed by `N-DB`!
pub struct GlobalSpotlightIndexer {
    slots: [SpotlightSlot; MAX_SPOTLIGHT_RECORDS],
    seeded_defaults: bool,
    total_queries: u64,
}

impl GlobalSpotlightIndexer {
    pub const fn new_empty() -> Self {
        Self {
            slots: [SpotlightSlot::empty(); MAX_SPOTLIGHT_RECORDS],
            seeded_defaults: false,
            total_queries: 0,
        }
    }

    /// Seeds built-in NitrogenOS flagship apps & deep links so Spotlight works immediately at boot!
    pub fn ensure_system_defaults(&mut self) {
        if self.seeded_defaults {
            return;
        }
        self.seeded_defaults = true;
        let sys_pid = ProcessId(1);
        let defaults = [
            ("Settings Dark Mode", "theme dark appearance style", "nitrogen://settings/display"),
            ("Calculator", "calc math hitung numbers", "nitrogen://calculator/main"),
            ("NotesPro", "notes memo tulisan ndb", "nitrogen://notes/list"),
            ("Browser TLS 1.3", "web https internet url", "nitrogen://browser/home"),
            ("Camera iOS 27", "photo video portrait raw", "nitrogen://camera/capture"),
            ("Files Vault", "storage download app pdf", "nitrogen://files/downloads"),
            ("AI Security Guard", "malware firewall threat npu", "nitrogen://guard/status"),
            ("Clock & Timer", "alarm stopwatch jam waktu", "nitrogen://clock/timer"),
            ("Weather", "cuaca suhu hujan forecast", "nitrogen://weather/today"),
        ];
        for (title, kw, uri) in defaults {
            let _ = self.index_item(sys_pid, N7SpotlightItem::new(title, kw, uri, 0), None);
        }
    }

    /// Indexes an app-owned item and mirrors its `(title -> deep_link)` into `N-DB` if provided!
    pub fn index_item(
        &mut self,
        owner_pid: ProcessId,
        item: N7SpotlightItem,
        ndb: Option<&mut NdbEngine>,
    ) -> Result<usize, DeepLinkError> {
        let uri = item.uri_str();
        let _parsed = parse_deep_link(uri)?;

        // Update existing entry with the same owner + URI if already present
        for (idx, slot) in self.slots.iter_mut().enumerate() {
            if slot.active && slot.owner_pid == owner_pid && slot.item.uri_str() == uri {
                slot.item = item;
                if let Some(db) = ndb {
                    let _ = db.put(owner_pid, item.title_str().as_bytes(), uri.as_bytes());
                }
                return Ok(idx);
            }
        }

        let pos = self
            .slots
            .iter()
            .position(|s| !s.active)
            .ok_or(DeepLinkError::InvalidChars)?;
        self.slots[pos] = SpotlightSlot {
            active: true,
            owner_pid,
            item,
        };
        if let Some(db) = ndb {
            let _ = db.put(owner_pid, item.title_str().as_bytes(), uri.as_bytes());
        }
        Ok(pos)
    }

    /// Executes an OS-wide case-insensitive Spotlight query and writes top ranked hits into `out`!
    pub fn search(&mut self, query: &str, out: &mut [Option<SpotlightHit>]) -> usize {
        self.ensure_system_defaults();
        self.total_queries = self.total_queries.saturating_add(1);
        for slot in out.iter_mut() {
            *slot = None;
        }
        let q_trim = query.trim();
        if q_trim.is_empty() || out.is_empty() {
            return 0;
        }
        let mut q_low = [0u8; 32];
        let ql = q_trim.len().min(32);
        for (i, &b) in q_trim.as_bytes()[..ql].iter().enumerate() {
            q_low[i] = b.to_ascii_lowercase();
        }
        let q_str = core::str::from_utf8(&q_low[..ql]).unwrap_or("");

        let mut count = 0usize;
        for slot in &self.slots {
            if !slot.active {
                continue;
            }
            let score = score_match(&slot.item, q_str);
            if score == 0 {
                continue;
            }
            let hit = SpotlightHit {
                owner_pid: slot.owner_pid,
                score,
                item: slot.item,
            };
            // Insertion sort into `out` keeping highest relevance scores first!
            let insert_cap = out.len();
            if count < insert_cap {
                out[count] = Some(hit);
                count += 1;
            } else if let Some(last) = out[insert_cap - 1] {
                if hit.score > last.score {
                    out[insert_cap - 1] = Some(hit);
                } else {
                    continue;
                }
            }
            // Bubble newly inserted element up by descending score
            let mut j = count.saturating_sub(1);
            while j > 0 {
                let prev_score = out[j - 1].map_or(0, |h| h.score);
                let cur_score = out[j].map_or(0, |h| h.score);
                if cur_score > prev_score {
                    out.swap(j - 1, j);
                    j -= 1;
                } else {
                    break;
                }
            }
        }
        count
    }

    pub fn purge_pid(&mut self, pid: ProcessId) -> usize {
        let mut removed = 0usize;
        for slot in &mut self.slots {
            if slot.active && slot.owner_pid == pid {
                *slot = SpotlightSlot::empty();
                removed += 1;
            }
        }
        removed
    }

    pub fn indexed_count(&self) -> usize {
        self.slots.iter().filter(|s| s.active).count()
    }

    pub const fn total_queries(&self) -> u64 {
        self.total_queries
    }
}

fn score_match(item: &N7SpotlightItem, q_lower: &str) -> u16 {
    let mut t_low = [0u8; 24];
    let t_bytes = item.title_str().as_bytes();
    let tl = t_bytes.len().min(24);
    for (i, &b) in t_bytes[..tl].iter().enumerate() {
        t_low[i] = b.to_ascii_lowercase();
    }
    let t_str = core::str::from_utf8(&t_low[..tl]).unwrap_or("");

    if t_str.starts_with(q_lower) {
        return 100;
    }
    if t_str.contains(q_lower) {
        return 75;
    }

    let mut k_low = [0u8; 32];
    let k_bytes = item.keywords_str().as_bytes();
    let kl = k_bytes.len().min(32);
    for (i, &b) in k_bytes[..kl].iter().enumerate() {
        k_low[i] = b.to_ascii_lowercase();
    }
    let k_str = core::str::from_utf8(&k_low[..kl]).unwrap_or("");
    if k_str.contains(q_lower) {
        return 50;
    }

    let mut u_low = [0u8; 48];
    let u_bytes = item.uri_str().as_bytes();
    let ul = u_bytes.len().min(48);
    for (i, &b) in u_bytes[..ul].iter().enumerate() {
        u_low[i] = b.to_ascii_lowercase();
    }
    let u_str = core::str::from_utf8(&u_low[..ul]).unwrap_or("");
    if u_str.contains(q_lower) {
        return 30;
    }
    0
}

pub static SPOTLIGHT_INDEXER: SpinLock<GlobalSpotlightIndexer> =
    SpinLock::new(GlobalSpotlightIndexer::new_empty());
