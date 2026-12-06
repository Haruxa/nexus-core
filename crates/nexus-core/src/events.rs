use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use nexus_types::{ConfigRevision, EventKind, NexusEvent, OperationId};
use serde_json::Value;
use tokio::sync::broadcast;

/// Bounded event queue capacity per `API.md` (slow consumers receive `events.gap`).
pub const DEFAULT_EVENT_CAPACITY: usize = 256;

/// Bounded, monotonically sequenced event bus for control-plane observers.
#[derive(Debug)]
pub struct EventBus {
    seq: AtomicU64,
    tx: broadcast::Sender<NexusEvent>,
}

impl EventBus {
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(1);
        let (tx, _) = broadcast::channel(cap);
        Self {
            seq: AtomicU64::new(0),
            tx,
        }
    }

    /// Publishes an event and returns the assigned monotonic sequence number.
    pub fn publish(
        &self,
        kind: EventKind,
        revision: Option<ConfigRevision>,
        operation_id: Option<OperationId>,
        payload: Value,
    ) -> u64 {
        let sequence = self.seq.fetch_add(1, Ordering::Relaxed) + 1;
        let timestamp_unix_ms = now_unix_ms();
        let event = NexusEvent {
            sequence,
            timestamp_unix_ms,
            kind,
            revision,
            operation_id,
            payload,
        };
        let _ = self.tx.send(event);
        sequence
    }

    #[must_use]
    pub fn subscribe(&self) -> broadcast::Receiver<NexusEvent> {
        self.tx.subscribe()
    }
}

impl Default for EventBus {
    fn default() -> Self {
        Self::new(DEFAULT_EVENT_CAPACITY)
    }
}

pub(crate) fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}
