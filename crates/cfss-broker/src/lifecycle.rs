//! Broker readiness. `Ready` is reachable only after every mandatory
//! initialization step has been recorded as successful.

use crate::{BrokerError, BrokerResult};
use cfss_ipc::ServiceState;
use std::sync::{Mutex, MutexGuard};

/// Mandatory steps, in order. The discriminant is the service-specific exit
/// code reported to the SCM when that step fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InitStep {
    ServiceIdentity = 1,
    Storage = 2,
    StorageAcl = 3,
    Policy = 4,
    Audit = 5,
    PipeSecurity = 6,
    Workers = 7,
}

pub const INIT_STEPS: [InitStep; 7] = [
    InitStep::ServiceIdentity,
    InitStep::Storage,
    InitStep::StorageAcl,
    InitStep::Policy,
    InitStep::Audit,
    InitStep::PipeSecurity,
    InitStep::Workers,
];

struct Inner {
    state: ServiceState,
    completed: usize,
    degraded: bool,
}

pub struct Lifecycle(Mutex<Inner>);

impl Default for Lifecycle {
    fn default() -> Self {
        Self::new()
    }
}

impl Lifecycle {
    pub const fn new() -> Self {
        Self(Mutex::new(Inner {
            state: ServiceState::Stopped,
            completed: 0,
            degraded: false,
        }))
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn state(&self) -> ServiceState {
        self.lock().state
    }

    /// `Stopped` to `Starting`. A failed or stopping instance never restarts.
    pub fn start(&self) -> BrokerResult<()> {
        let mut inner = self.lock();
        if inner.state != ServiceState::Stopped || inner.completed != 0 {
            return Err(BrokerError::Internal("invalid lifecycle start".into()));
        }
        inner.state = ServiceState::Starting;
        Ok(())
    }

    /// The step that must succeed next, if any.
    pub fn pending(&self) -> Option<InitStep> {
        INIT_STEPS.get(self.lock().completed).copied()
    }

    /// Record a successful step. Steps cannot be skipped or repeated.
    pub fn complete(&self, step: InitStep) -> BrokerResult<()> {
        let mut inner = self.lock();
        if inner.state != ServiceState::Starting || INIT_STEPS.get(inner.completed) != Some(&step) {
            return Err(BrokerError::Internal(format!(
                "initialization step out of order: {step:?}"
            )));
        }
        inner.completed += 1;
        Ok(())
    }

    /// Publish readiness: `Ready`, or `Degraded` if a degradation was noted.
    pub fn publish(&self) -> BrokerResult<ServiceState> {
        let mut inner = self.lock();
        if inner.state != ServiceState::Starting || inner.completed != INIT_STEPS.len() {
            return Err(BrokerError::Internal("initialization is incomplete".into()));
        }
        inner.state = if inner.degraded {
            ServiceState::Degraded
        } else {
            ServiceState::Ready
        };
        Ok(inner.state)
    }

    /// Sticky until the service restarts.
    pub fn degrade(&self) {
        let mut inner = self.lock();
        inner.degraded = true;
        if inner.state == ServiceState::Ready {
            inner.state = ServiceState::Degraded;
        }
    }

    pub fn stopping(&self) {
        let mut inner = self.lock();
        if !matches!(inner.state, ServiceState::Stopped | ServiceState::Failed) {
            inner.state = ServiceState::Stopping;
        }
    }

    pub fn stopped(&self) {
        let mut inner = self.lock();
        if inner.state != ServiceState::Failed {
            inner.state = ServiceState::Stopped;
        }
    }

    pub fn fail(&self) {
        self.lock().state = ServiceState::Failed;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn initialized() -> Lifecycle {
        let life = Lifecycle::new();
        life.start().unwrap();
        for step in INIT_STEPS {
            life.complete(step).unwrap();
        }
        life
    }

    #[test]
    fn ready_requires_every_step_in_order() {
        let life = Lifecycle::new();
        assert!(life.publish().is_err());
        life.start().unwrap();
        assert!(life.complete(InitStep::Storage).is_err());
        for step in &INIT_STEPS[..6] {
            life.complete(*step).unwrap();
            assert!(life.publish().is_err());
            assert_eq!(life.state(), ServiceState::Starting);
        }
        life.complete(InitStep::Workers).unwrap();
        assert_eq!(life.publish().unwrap(), ServiceState::Ready);
    }

    #[test]
    fn degradation_is_sticky() {
        let life = initialized();
        life.degrade();
        assert_eq!(life.publish().unwrap(), ServiceState::Degraded);
        let life = initialized();
        life.publish().unwrap();
        life.degrade();
        assert_eq!(life.state(), ServiceState::Degraded);
    }

    #[test]
    fn stop_and_failure_cannot_become_ready() {
        let life = initialized();
        life.stopping();
        assert!(life.publish().is_err());
        life.stopped();
        assert!(life.start().is_err());

        let life = initialized();
        life.fail();
        life.stopping();
        life.stopped();
        assert_eq!(life.state(), ServiceState::Failed);
        assert!(life.publish().is_err());
    }
}
