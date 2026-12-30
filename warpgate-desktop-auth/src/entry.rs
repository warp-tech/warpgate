//! The credential entry field of the RDP and VNC hold screens: a password that the client
//! did not send, or a TOTP. Each protocol maps its raw key events to an [`EntryAction`]

use std::sync::Arc;

use tokio::sync::Mutex;
use tracing::warn;
use warpgate_common::Secret;
use warpgate_common::auth::{AuthCredential, AuthState};
use warpgate_common::helpers::otp::OTP_DIGITS;
use warpgate_core::Services;
use warpgate_core::auth::submit_credential;

/// Max wrong entries of one credential before the hold screen gives up
pub const MAX_ENTRY_ATTEMPTS: usize = 3;

/// Unauthenticated viewers fill this field. It must not grow without limit
const MAX_PASSWORD_BYTES: usize = 1024;

/// One key event's effect on the entry field
#[derive(Clone, Copy)]
pub enum EntryAction {
    Char(char),
    Backspace,
    Submit,
}

/// The credential being typed
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    Password,
    Otp,
}

/// Counts wrong attempts across entries of one credential
pub struct CredentialEntry {
    kind: EntryKind,
    entered: String,
    failures: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryOutcome {
    Applied,
    Validated,
    TooManyFailures,
}

impl CredentialEntry {
    pub const fn new(kind: EntryKind) -> Self {
        Self {
            kind,
            entered: String::new(),
            failures: 0,
        }
    }

    pub const fn kind(&self) -> EntryKind {
        self.kind
    }

    pub fn entered(&self) -> &str {
        &self.entered
    }

    /// Returns `true` when the entry is ready to validate: Enter on a non-empty field, or a
    /// full OTP
    fn edit(&mut self, action: EntryAction) -> bool {
        match action {
            EntryAction::Char(c) => match self.kind {
                EntryKind::Otp => {
                    // OTP chars are always ASCII digits, so byte length == char count.
                    if c.is_ascii_digit() && self.entered.len() < OTP_DIGITS {
                        self.entered.push(c);
                    }
                    self.entered.len() >= OTP_DIGITS
                }
                EntryKind::Password => {
                    if !c.is_control() && self.entered.len() < MAX_PASSWORD_BYTES {
                        self.entered.push(c);
                    }
                    false
                }
            },
            EntryAction::Backspace => {
                self.entered.pop();
                false
            }
            EntryAction::Submit => !self.entered.is_empty(),
        }
    }

    /// Validate a completed entry against `state`. [`EntryOutcome::TooManyFailures`] means
    /// that the session should end
    pub async fn apply(
        &mut self,
        action: EntryAction,
        services: &Services,
        state: &Arc<Mutex<AuthState>>,
    ) -> EntryOutcome {
        if !self.edit(action) {
            return EntryOutcome::Applied;
        }

        let entered = Secret::new(std::mem::take(&mut self.entered));
        let credential = match self.kind {
            EntryKind::Password => AuthCredential::Password(entered),
            EntryKind::Otp => AuthCredential::Otp(entered),
        };
        // The shared validator emits the same audit event as the other protocols. A
        // validation error counts as a wrong entry
        let valid = submit_credential(
            &mut *state.lock().await,
            credential,
            services.config_provider.as_ref(),
            &services.login_protection,
        )
        .await
        .is_ok_and(|outcome| outcome.is_valid());
        if valid {
            return EntryOutcome::Validated;
        }

        warn!(
            credential = ?self.kind,
            "Incorrect credential entered on the holding screen"
        );
        self.failures += 1;

        if self.failures >= MAX_ENTRY_ATTEMPTS {
            EntryOutcome::TooManyFailures
        } else {
            EntryOutcome::Applied
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(kind: EntryKind) -> CredentialEntry {
        CredentialEntry::new(kind)
    }

    #[test]
    fn otp_takes_digits_only_and_submits_when_full() {
        let mut e = entry(EntryKind::Otp);
        assert!(!e.edit(EntryAction::Char('a')));
        assert_eq!(e.entered(), "");
        for c in "12345".chars() {
            assert!(!e.edit(EntryAction::Char(c)));
        }
        assert!(e.edit(EntryAction::Char('6')));
        assert_eq!(e.entered(), "123456");
    }

    #[test]
    fn password_takes_any_printable_char_and_waits_for_enter() {
        let mut e = entry(EntryKind::Password);
        for c in "p@ss Wörd".chars() {
            assert!(!e.edit(EntryAction::Char(c)));
        }
        assert!(!e.edit(EntryAction::Char('\u{8}')));
        assert_eq!(e.entered(), "p@ss Wörd");
        assert!(!e.edit(EntryAction::Backspace));
        assert_eq!(e.entered(), "p@ss Wör");
        assert!(e.edit(EntryAction::Submit));
    }

    #[test]
    fn password_stops_growing_at_the_cap() {
        let mut e = entry(EntryKind::Password);
        for _ in 0..=MAX_PASSWORD_BYTES {
            e.edit(EntryAction::Char('x'));
        }
        assert_eq!(e.entered().len(), MAX_PASSWORD_BYTES);
    }

    #[test]
    fn submitting_an_empty_field_is_a_no_op() {
        assert!(!entry(EntryKind::Password).edit(EntryAction::Submit));
        assert!(!entry(EntryKind::Otp).edit(EntryAction::Submit));
    }
}
