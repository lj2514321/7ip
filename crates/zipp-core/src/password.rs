#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasswordStage {
    OpenHeader,
    ExtractContent,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PasswordAttempt {
    Candidate(String),
    NeedUserPrompt,
    Exhausted,
}

/// Prevents infinite password retry loops while trying session/history/keyring candidates in order.
#[derive(Debug, Clone)]
pub struct PasswordStateMachine {
    candidates: Vec<String>,
    cursor: usize,
    max_auto_attempts: usize,
    attempts_used: usize,
    manual_attempts: usize,
    max_manual_attempts: usize,
    last_succeeded: Option<String>,
}

impl PasswordStateMachine {
    pub fn new(candidates: Vec<String>) -> Self {
        let mut deduped = Vec::new();
        for c in candidates {
            if !c.is_empty() && !deduped.contains(&c) {
                deduped.push(c);
            }
        }
        Self {
            max_auto_attempts: deduped.len().min(32),
            candidates: deduped,
            cursor: 0,
            attempts_used: 0,
            manual_attempts: 0,
            max_manual_attempts: 5,
            last_succeeded: None,
        }
    }

    pub fn next_auto(&mut self) -> PasswordAttempt {
        if self.attempts_used >= self.max_auto_attempts || self.cursor >= self.candidates.len() {
            if self.manual_attempts >= self.max_manual_attempts {
                return PasswordAttempt::Exhausted;
            }
            return PasswordAttempt::NeedUserPrompt;
        }
        let pw = self.candidates[self.cursor].clone();
        self.cursor += 1;
        self.attempts_used += 1;
        PasswordAttempt::Candidate(pw)
    }

    pub fn record_manual_attempt(&mut self) -> bool {
        if self.manual_attempts >= self.max_manual_attempts {
            return false;
        }
        self.manual_attempts += 1;
        true
    }

    pub fn mark_succeeded(&mut self, pw: String) {
        self.last_succeeded = Some(pw);
    }

    pub fn last_succeeded(&self) -> Option<&str> {
        self.last_succeeded.as_deref()
    }
}

/// Interactive callback for supplying a missing or retried archive password.
pub trait PasswordPrompt {
    /// Prompt the user for a password at `stage`.
    ///
    /// Return `None` to signal cancellation; `previous_failed` is `true` on retry after a wrong password.
    fn prompt(&mut self, stage: PasswordStage, previous_failed: bool) -> Option<String>;
}
