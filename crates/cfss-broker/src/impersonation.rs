//! Reversion guard for pipe impersonation, separated from Win32 so that the
//! failure paths can be tested on any platform.

/// The two effects the guard needs.
pub(crate) trait Reverter {
    /// Return the thread to the service identity, or report the OS error code.
    fn revert(&self) -> Result<(), u32>;
    /// Called when the thread is stuck with a client identity. Production
    /// implementations must not return.
    fn fail_stop(&self);
}

/// Armed from construction until a reversion is confirmed.
pub(crate) struct RevertGuard<R: Reverter> {
    reverter: R,
    active: bool,
}

impl<R: Reverter> RevertGuard<R> {
    /// The caller must have just started impersonating successfully.
    pub(crate) fn armed(reverter: R) -> Self {
        Self {
            reverter,
            active: true,
        }
    }

    /// The guard stays armed if this fails, so `Drop` makes one more attempt.
    pub(crate) fn revert(mut self) -> Result<(), u32> {
        self.reverter.revert()?;
        self.active = false;
        Ok(())
    }
}

impl<R: Reverter> Drop for RevertGuard<R> {
    fn drop(&mut self) {
        if self.active && self.reverter.revert().is_err() {
            self.reverter.fail_stop();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    /// Fails the first `failures` reversion attempts.
    #[derive(Default)]
    struct Fake {
        failures: u32,
        attempts: Cell<u32>,
        stopped: Cell<bool>,
    }

    impl Reverter for &Fake {
        fn revert(&self) -> Result<(), u32> {
            self.attempts.set(self.attempts.get() + 1);
            if self.attempts.get() <= self.failures {
                Err(5)
            } else {
                Ok(())
            }
        }
        fn fail_stop(&self) {
            self.stopped.set(true);
        }
    }

    fn fake(failures: u32) -> Fake {
        Fake {
            failures,
            ..Fake::default()
        }
    }

    #[test]
    fn a_successful_revert_disarms() {
        let f = fake(0);
        assert_eq!(RevertGuard::armed(&f).revert(), Ok(()));
        assert_eq!((f.attempts.get(), f.stopped.get()), (1, false));
    }

    #[test]
    fn a_failed_revert_is_reported_and_retried_once() {
        let f = fake(1);
        assert_eq!(RevertGuard::armed(&f).revert(), Err(5));
        assert_eq!((f.attempts.get(), f.stopped.get()), (2, false));
    }

    #[test]
    fn two_failures_fail_stop() {
        let f = fake(2);
        assert_eq!(RevertGuard::armed(&f).revert(), Err(5));
        assert!(f.stopped.get());
    }

    #[test]
    fn unwinding_reverts() {
        let f = fake(0);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = RevertGuard::armed(&f);
            panic!("boom");
        }));
        assert!(result.is_err());
        assert_eq!((f.attempts.get(), f.stopped.get()), (1, false));
    }
}
