//! Test-only tracing capture used to assert that authentication logs never
//! contain passwords, shared secrets or TOTP material.

use std::sync::{Arc, Mutex};

use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Metadata, Subscriber};

struct FieldCollector {
    text: String,
}

impl Visit for FieldCollector {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        self.text
            .push_str(&format!("{}={:?} ", field.name(), value));
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        self.text.push_str(&format!("{}={} ", field.name(), value));
    }
}

struct CaptureSubscriber {
    events: Arc<Mutex<Vec<String>>>,
}

impl Subscriber for CaptureSubscriber {
    fn enabled(&self, _metadata: &Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, _span: &Attributes<'_>) -> Id {
        Id::from_u64(1)
    }

    fn record(&self, _span: &Id, _values: &Record<'_>) {}

    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, event: &Event<'_>) {
        let mut collector = FieldCollector {
            text: String::new(),
        };
        event.record(&mut collector);
        collector
            .text
            .push_str(&format!("message={:?}", event.metadata().name()));
        self.events.lock().unwrap().push(collector.text);
    }

    fn enter(&self, _span: &Id) {}

    fn exit(&self, _span: &Id) {}
}

/// Run `f` with a thread-local subscriber that records every event's fields.
pub(crate) fn capture_logs<T>(f: impl FnOnce() -> T) -> (T, Vec<String>) {
    let events = Arc::new(Mutex::new(Vec::new()));
    let subscriber = CaptureSubscriber {
        events: Arc::clone(&events),
    };
    // Keep a second live dispatch registered for the duration of the capture.
    // tracing-core's callsite interest cache uses the thread-local subscriber
    // directly when only one scoped dispatcher exists, which lets a parallel
    // test thread without a subscriber cache Interest::never for our callsites.
    let _keepalive = tracing::Dispatch::new(CaptureSubscriber {
        events: Arc::clone(&events),
    });
    let result = tracing::subscriber::with_default(subscriber, || {
        tracing::callsite::rebuild_interest_cache();
        f()
    });
    let logs = events.lock().unwrap().clone();
    (result, logs)
}
