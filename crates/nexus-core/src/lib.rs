//! Unprivileged control plane: supervisor state machine, bounded event bus, and cancellation.

pub mod events;
pub mod smart;
pub mod supervisor;
pub mod transaction;

pub use events::{DEFAULT_EVENT_CAPACITY, EventBus};
pub use smart::{SmartApplyOutcome, SmartService};
pub use supervisor::{CancelSignal, Supervisor, SupervisorSnapshot, SupervisorTimeouts};
pub use transaction::{
    ApplyAction, ConfigPlan, ConfigTransactionManager, TransactionApplyOutcome, plan_config_diff,
};
