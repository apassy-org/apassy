//! Worker tasks whose results are polled by the host.

use super::{Topic, Waker};
use std::sync::mpsc::{self, Receiver, TryRecvError};

/// The result of a poll of a [`Task`].
pub(crate) enum TaskPoll<T> {
    Waiting,
    Done(T),
    /// The worker thread ended without a result.
    Lost,
}

/// Work on a worker thread. The UI thread polls the result.
pub(crate) struct Task<T> {
    result: Receiver<T>,
}

impl<T: Send + 'static> Task<T> {
    pub(crate) fn spawn_waking(
        waker: &Waker,
        topic: Topic,
        work: impl FnOnce() -> T + Send + 'static,
    ) -> Self {
        let waker = waker.clone();
        Self::spawn_with(Some(Box::new(move || waker(topic))), work)
    }

    /// Run `work` on a new thread. `wake` notifies the caller when the work ends.
    pub(crate) fn spawn_with(
        wake: Option<Box<dyn FnOnce() + Send>>,
        work: impl FnOnce() -> T + Send + 'static,
    ) -> Self {
        let (sender, result) = mpsc::channel();
        let _ = std::thread::Builder::new()
            .name("apassy-owner-task".to_owned())
            .spawn(move || {
                let _ = sender.send(work());
                if let Some(wake) = wake {
                    wake();
                }
            });
        Self { result }
    }

    /// A task whose result is there already, for a test.
    #[cfg(test)]
    pub(crate) fn ready(value: T) -> Self {
        let (sender, result) = mpsc::channel();
        let _ = sender.send(value);
        Self { result }
    }

    pub(crate) fn poll(&self) -> TaskPoll<T> {
        match self.result.try_recv() {
            Ok(value) => TaskPoll::Done(value),
            Err(TryRecvError::Empty) => TaskPoll::Waiting,
            Err(TryRecvError::Disconnected) => TaskPoll::Lost,
        }
    }
}
