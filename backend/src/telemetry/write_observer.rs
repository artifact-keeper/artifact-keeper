//! Sees the database writes a request makes, for the read retry (#5941).
//!
//! The layer that replays a lost read is
//! [`db_read_retry`](crate::api::middleware::db_read_retry). It may replay only
//! a request that wrote nothing, which [`WriteObserver`] finds out from the
//! statement events sqlx emits.

use std::any::TypeId;

use tracing::field::{Field, Visit};
use tracing::subscriber::Interest;
use tracing::{Event, Level, Metadata, Subscriber};
use tracing_subscriber::filter::LevelFilter;
use tracing_subscriber::layer::{Context, Layer};

use crate::util::request_context::{note_write, observing};

/// Environment variable that turns the retry off (`false`, `0`, `no`, `off`).
pub const ENV_VAR: &str = "DATABASE_READ_RETRY";

/// The tracing target sqlx reports every statement on.
const SQLX_QUERY_TARGET: &str = "sqlx::query";

/// Whether the retry is on: everything except an explicit off value.
pub fn enabled_from_env() -> bool {
    parse_enabled(std::env::var(ENV_VAR).ok().as_deref())
}

pub(crate) fn parse_enabled(value: Option<&str>) -> bool {
    !matches!(
        value.map(|v| v.trim().to_ascii_lowercase()).as_deref(),
        Some("false" | "0" | "no" | "off")
    )
}

/// Whether a statement is anything other than a plain read. `text` is the
/// statement as sqlx reports it (its `db.statement`, or the `summary` for a
/// short one). Conservative: an unrecognised leading keyword counts as a
/// write, and so does `BEGIN`, since the transaction exists to write.
///
/// It runs on every statement of a request under the layer, so it neither
/// allocates nor copies: it walks the bytes once and compares words in
/// place, ignoring ASCII case, and only a word of a modifier's length is
/// compared at all. Most statements are decided by their first word; only a
/// `SELECT`-like one is scanned on for a modifying word.
pub(crate) fn is_write_statement(text: &str) -> bool {
    let mut words = SqlWords {
        bytes: text.as_bytes(),
        pos: 0,
    };
    let Some(first) = words.next() else {
        return false;
    };
    let first_is = |k: &[u8]| first.eq_ignore_ascii_case(k);
    if first_is(b"select")
        || first_is(b"with")
        || first_is(b"values")
        || first_is(b"table")
        || first_is(b"show")
    {
        words.any(is_modifier)
    } else if first_is(b"explain") {
        words.any(|w| w.eq_ignore_ascii_case(b"analyze") || w.eq_ignore_ascii_case(b"analyse"))
    } else {
        // Ending a transaction writes nothing of its own; the BEGIN (and the
        // statements in it) already decided.
        !(first_is(b"commit") || first_is(b"rollback") || first_is(b"end"))
    }
}

/// A word that makes a `SELECT`-like statement a write.
fn is_modifier(word: &[u8]) -> bool {
    let is = |k: &[u8]| word.eq_ignore_ascii_case(k);
    match word.len() {
        4 => is(b"into"),
        5 => is(b"merge") || is(b"share"),
        6 => is(b"insert") || is(b"update") || is(b"delete") || is(b"setval"),
        7 => is(b"nextval"),
        8 => is(b"truncate"),
        _ => false,
    }
}

/// The words of a statement: runs of ASCII letters, digits and `_`, borrowed
/// from it. Any other byte, including every byte of a non-ASCII character,
/// separates words.
struct SqlWords<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Iterator for SqlWords<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<&'a [u8]> {
        let rest = self.bytes.get(self.pos..)?;
        let start = self.pos + rest.iter().position(|&b| WORD_BYTE[b as usize])?;
        let len = self.bytes[start..]
            .iter()
            .position(|&b| !WORD_BYTE[b as usize])
            .unwrap_or(self.bytes.len() - start);
        self.pos = start + len;
        Some(&self.bytes[start..self.pos])
    }
}

/// The bytes a word is made of: ASCII letters, digits and `_`.
const WORD_BYTE: [bool; 256] = {
    let mut table = [false; 256];
    let mut i = 0;
    while i < 256 {
        let b = i as u8;
        table[i] = b.is_ascii_alphanumeric() || b == b'_';
        i += 1;
    }
    table
};

/// Classifies a `sqlx::query` event from its fields, in place: sqlx records
/// `summary` (the first words) and then `db.statement` (the whole statement,
/// empty when the summary is all of it) as `&str`, which are inspected
/// without being copied. A summary that already reads as a write decides,
/// and the statement is not scanned.
#[derive(Default)]
struct StatementVisitor {
    summary: Option<bool>,
    statement: Option<bool>,
}

impl StatementVisitor {
    fn wrote(&self) -> bool {
        self.statement.or(self.summary).unwrap_or(false)
    }
}

impl Visit for StatementVisitor {
    fn record_str(&mut self, field: &Field, value: &str) {
        match field.name() {
            "summary" => self.summary = Some(is_write_statement(value)),
            "db.statement" if self.summary != Some(true) && !value.trim().is_empty() => {
                self.statement = Some(is_write_statement(value));
            }
            _ => {}
        }
    }

    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        // Not how sqlx records these fields; kept so a change there cannot
        // turn a write into a read unnoticed.
        if matches!(field.name(), "summary" | "db.statement") {
            let text = format!("{value:?}");
            self.record_str(field, text.trim_matches('"'));
        }
    }
}

pub(crate) fn is_sqlx_statement(metadata: &Metadata<'_>) -> bool {
    metadata.target() == SQLX_QUERY_TARGET && *metadata.level() <= Level::DEBUG
}

/// Wraps the process's root log filter (`RUST_LOG`) so that, while a request
/// runs under
/// [`db_read_retry`](crate::api::middleware::db_read_retry::db_read_retry), sqlx's per-statement events are inspected
/// for writes, whatever `RUST_LOG` says. What reaches the log layers is
/// unchanged: after inspection an event is passed on only if the wrapped
/// filter enables it. Outside such a request the wrapper adds one
/// target comparison and a task-local lookup per sqlx statement.
///
/// With the retry off (`DATABASE_READ_RETRY=false`) it is inert: every call
/// goes straight to the wrapped filter, so callsite interest is cached as
/// before and nothing is inspected or looked up per statement.
pub struct WriteObserver<F> {
    inner: F,
    active: bool,
}

/// Wrap `inner` (the root filter) in a [`WriteObserver`], active unless
/// `DATABASE_READ_RETRY` turns the retry off. Whether writes are then
/// actually seen is established by
/// [`prove_write_detection`](crate::api::middleware::db_read_retry::prove_write_detection).
pub fn observe_writes<F>(inner: F) -> WriteObserver<F> {
    observe_writes_if(inner, enabled_from_env())
}

/// [`observe_writes`] with the retry setting given.
pub fn observe_writes_if<F>(inner: F, active: bool) -> WriteObserver<F> {
    WriteObserver { inner, active }
}

impl<S: Subscriber, F: Layer<S>> Layer<S> for WriteObserver<F> {
    fn on_register_dispatch(&self, subscriber: &tracing::Dispatch) {
        self.inner.on_register_dispatch(subscriber);
    }

    fn on_layer(&mut self, subscriber: &mut S) {
        self.inner.on_layer(subscriber);
    }

    fn register_callsite(&self, metadata: &'static Metadata<'static>) -> Interest {
        let inner = self.inner.register_callsite(metadata);
        if self.active && is_sqlx_statement(metadata) {
            // Decided per event: inspected inside a retry scope, otherwise
            // up to the wrapped filter.
            Interest::sometimes()
        } else {
            inner
        }
    }

    fn enabled(&self, metadata: &Metadata<'_>, ctx: Context<'_, S>) -> bool {
        (self.active && is_sqlx_statement(metadata) && observing())
            || self.inner.enabled(metadata, ctx)
    }

    fn event_enabled(&self, event: &Event<'_>, ctx: Context<'_, S>) -> bool {
        if self.active && is_sqlx_statement(event.metadata()) && observing() {
            let mut visitor = StatementVisitor::default();
            event.record(&mut visitor);
            if visitor.wrote() {
                note_write();
            }
            return self.inner.enabled(event.metadata(), ctx.clone())
                && self.inner.event_enabled(event, ctx);
        }
        self.inner.event_enabled(event, ctx)
    }

    fn max_level_hint(&self) -> Option<LevelFilter> {
        if !self.active {
            return self.inner.max_level_hint();
        }
        // sqlx reports ordinary statements at DEBUG; keep them reachable.
        self.inner
            .max_level_hint()
            .map(|hint| hint.max(LevelFilter::DEBUG))
    }

    fn on_new_span(
        &self,
        attrs: &tracing::span::Attributes<'_>,
        id: &tracing::span::Id,
        ctx: Context<'_, S>,
    ) {
        self.inner.on_new_span(attrs, id, ctx);
    }

    fn on_record(
        &self,
        span: &tracing::span::Id,
        values: &tracing::span::Record<'_>,
        ctx: Context<'_, S>,
    ) {
        self.inner.on_record(span, values, ctx);
    }

    fn on_follows_from(
        &self,
        span: &tracing::span::Id,
        follows: &tracing::span::Id,
        ctx: Context<'_, S>,
    ) {
        self.inner.on_follows_from(span, follows, ctx);
    }

    fn on_event(&self, event: &Event<'_>, ctx: Context<'_, S>) {
        self.inner.on_event(event, ctx);
    }

    fn on_enter(&self, id: &tracing::span::Id, ctx: Context<'_, S>) {
        self.inner.on_enter(id, ctx);
    }

    fn on_exit(&self, id: &tracing::span::Id, ctx: Context<'_, S>) {
        self.inner.on_exit(id, ctx);
    }

    fn on_close(&self, id: tracing::span::Id, ctx: Context<'_, S>) {
        self.inner.on_close(id, ctx);
    }

    fn on_id_change(&self, old: &tracing::span::Id, new: &tracing::span::Id, ctx: Context<'_, S>) {
        self.inner.on_id_change(old, new, ctx);
    }

    unsafe fn downcast_raw(&self, id: TypeId) -> Option<*const ()> {
        if id == TypeId::of::<Self>() {
            Some(self as *const Self as *const ())
        } else {
            // SAFETY: forwarded unchanged to the wrapped layer, whose own
            // implementation upholds the contract.
            unsafe { self.inner.downcast_raw(id) }
        }
    }
}

/// A layer that does nothing, behind a per-layer filter that enables sqlx's
/// statement events inside a retry scope whatever `RUST_LOG` says. A
/// subscriber with per-layer filters (the OTLP path) answers
/// `tracing::enabled!` from those filters, so without one that wants the
/// statement events sqlx would not emit them at `RUST_LOG=info`, and the
/// [`WriteObserver`] would see nothing. It records nothing itself: the
/// events still stop at the [`WriteObserver`] unless `RUST_LOG` enables them.
///
/// `active: false` (the retry is off) makes it want nothing at all.
pub fn statement_interest_layer<S>(active: bool) -> impl Layer<S> + Send + Sync
where
    S: Subscriber + for<'a> tracing_subscriber::registry::LookupSpan<'a>,
{
    struct Noop;
    impl<S: Subscriber> Layer<S> for Noop {}
    let filter = tracing_subscriber::filter::DynFilterFn::new(
        |metadata: &Metadata<'_>, _cx: &Context<'_, S>| is_sqlx_statement(metadata) && observing(),
    )
    .with_callsite_filter(move |metadata| {
        if active && is_sqlx_statement(metadata) {
            Interest::sometimes()
        } else {
            Interest::never()
        }
    })
    .with_max_level_hint(LevelFilter::DEBUG);
    Noop.with_filter(filter)
}
