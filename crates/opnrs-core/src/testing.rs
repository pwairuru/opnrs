//! Test doubles shared across OPNrs test suites.

use crate::error::{Error, Result};
use crate::exec::{CommandExecutor, CommandOutput, CommandSpec};
use std::collections::VecDeque;
use std::sync::Mutex;

/// Records every command and replies from a FIFO queue of canned responses.
/// With an empty queue, commands succeed with empty stdout.
#[derive(Debug, Default)]
pub struct MockExecutor {
    calls: Mutex<Vec<CommandSpec>>,
    responses: Mutex<VecDeque<Result<CommandOutput>>>,
}

impl MockExecutor {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push_output(&self, status: i32, stdout: impl Into<String>, stderr: impl Into<String>) {
        self.push_response(Ok(CommandOutput {
            status,
            stdout: stdout.into(),
            stderr: stderr.into(),
        }));
    }

    pub fn push_stdout(&self, stdout: impl Into<String>) {
        self.push_output(0, stdout, "");
    }

    pub fn push_error(&self, error: Error) {
        self.push_response(Err(error));
    }

    pub fn push_response(&self, response: Result<CommandOutput>) {
        self.responses
            .lock()
            .expect("mock responses lock")
            .push_back(response);
    }

    pub fn calls(&self) -> Vec<CommandSpec> {
        self.calls.lock().expect("mock calls lock").clone()
    }

    pub fn call_count(&self) -> usize {
        self.calls.lock().expect("mock calls lock").len()
    }

    pub fn was_called(&self, program: &str, args: &[&str]) -> bool {
        self.calls().iter().any(|c| {
            c.program == program && c.args.iter().map(String::as_str).eq(args.iter().copied())
        })
    }

    pub fn clear(&self) {
        self.calls.lock().expect("mock calls lock").clear();
    }
}

impl CommandExecutor for MockExecutor {
    fn execute(&self, spec: &CommandSpec) -> Result<CommandOutput> {
        spec.validate()?;
        self.calls
            .lock()
            .expect("mock calls lock")
            .push(spec.clone());
        match self
            .responses
            .lock()
            .expect("mock responses lock")
            .pop_front()
        {
            Some(resp) => resp,
            None => Ok(CommandOutput::ok("")),
        }
    }
}
