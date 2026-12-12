use serde::Serialize;
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use tracing_subscriber::Layer;

const MAX_LOG_ENTRIES: usize = 400;

/// Thread-safe ring buffer capturing recent tracing log lines for the Web Admin panel.
#[derive(Clone, Default)]
pub struct LogBuffer {
    entries: Arc<Mutex<VecDeque<LogEntry>>>,
}

#[derive(Debug, Clone, Serialize)]
pub struct LogEntry {
    pub ts: u64,
    pub level: String,
    pub target: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub event_id: Option<String>,
    pub message: String,
}

impl LogBuffer {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&self, level: String, target: String, message: String) {
        let event_id =
            crate::log_events::LogCode::extract_from_message(&message).map(|c| c.as_str().to_string());
        self.push_with_event_id(level, target, event_id, message);
    }

    pub fn push_with_event_id(
        &self,
        level: String,
        target: String,
        event_id: Option<String>,
        message: String,
    ) {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        if let Ok(mut q) = self.entries.lock() {
            if q.len() >= MAX_LOG_ENTRIES {
                q.pop_front();
            }
            q.push_back(LogEntry {
                ts,
                level,
                target,
                event_id,
                message,
            });
        }
    }

    pub fn snapshot(&self) -> Vec<LogEntry> {
        self.entries
            .lock()
            .map(|q| q.iter().cloned().collect())
            .unwrap_or_default()
    }
}

/// `tracing_subscriber::Layer` that mirrors log events into a [`LogBuffer`].
pub struct LogBufferLayer {
    buffer: LogBuffer,
}

impl LogBufferLayer {
    pub fn new(buffer: LogBuffer) -> Self {
        Self { buffer }
    }
}

struct MessageVisitor(String);

impl tracing::field::Visit for MessageVisitor {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            self.0 = format!("{value:?}");
        } else if self.0.is_empty() {
            self.0 = format!("{}={value:?}", field.name());
        } else {
            self.0.push_str(&format!(" {}={value:?}", field.name()));
        }
    }

    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        if field.name() == "message" {
            self.0 = value.to_string();
        } else if self.0.is_empty() {
            self.0 = format!("{}={value}", field.name());
        } else {
            self.0.push_str(&format!(" {}={value}", field.name()));
        }
    }
}

impl<S: tracing::Subscriber> Layer<S> for LogBufferLayer {
    fn on_event(
        &self,
        event: &tracing::Event<'_>,
        _ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        let meta = event.metadata();
        if let Some((code, pre_sanitized)) = crate::log_events::current_emitted_event() {
            // `log_events::emit` already renders `Sensitive` -> `<redacted>` and scrubs `Scrubbed`
            // arguments via `sanitize_log_message`; avoid redundant second full-pass scrubbing.
            self.buffer.push_with_event_id(
                meta.level().to_string(),
                meta.target().to_string(),
                Some(code.as_str().to_string()),
                pre_sanitized,
            );
            return;
        }
        let mut visitor = MessageVisitor(String::new());
        event.record(&mut visitor);
        let sanitized = crate::debug_trace::sanitize_log_message(&visitor.0);
        self.buffer.push(
            meta.level().to_string(),
            meta.target().to_string(),
            sanitized,
        );
    }
}

