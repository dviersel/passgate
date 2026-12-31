// SPDX-License-Identifier: GPL-3.0-or-later
//! One client connection: framed messages with timeouts (INV-13).

use std::io;
use std::time::Duration;

use async_trait::async_trait;
use passgate_backend_api::{LoginUi, VaultError};
use passgate_proto::{
    ClientMsg, DaemonMsg, ErrorCode, FrameError, PromptKind, Response, SecretValue, read_frame, write_frame,
};
use rustix::io::Errno;
use tokio::net::{UnixListener, UnixStream};
use tracing::warn;

/// How long a client may take to send its request.
pub const REQUEST_READ_TIMEOUT: Duration = Duration::from_secs(5);
/// How long a user may take to answer a login prompt.
pub const PROMPT_ANSWER_TIMEOUT: Duration = Duration::from_secs(300);

/// Pause before accepting again while the system is short of something.
const ACCEPT_PAUSE: Duration = Duration::from_millis(100);

/// The next client of `listener`. Temporary errors, such as running out of
/// file descriptors, are logged and waited out: they must not end the daemon
/// and the requests it is serving.
pub(crate) async fn accept(listener: &UnixListener) -> io::Result<UnixStream> {
    accept_with(|| listener.accept()).await.map(|(stream, _)| stream)
}

async fn accept_with<T, F: Future<Output = io::Result<T>>>(mut next: impl FnMut() -> F) -> io::Result<T> {
    loop {
        let error = match next().await {
            Ok(client) => return Ok(client),
            Err(e) => e,
        };
        let Some(pause) = temporary(&error) else { return Err(error) };
        warn!("cannot accept a connection now: {error}");
        tokio::time::sleep(pause).await;
    }
}

/// How long to wait after `error`; `None` if waiting does not help.
fn temporary(error: &io::Error) -> Option<Duration> {
    match Errno::from_io_error(error)? {
        // Only that one client is affected.
        Errno::CONNABORTED | Errno::INTR => Some(Duration::ZERO),
        Errno::MFILE | Errno::NFILE | Errno::NOBUFS | Errno::NOMEM => Some(ACCEPT_PAUSE),
        _ => None,
    }
}

/// A connected client.
pub struct Conn {
    stream: UnixStream,
    /// What to answer if the request runs out of time, when "timed out"
    /// alone would mislead.
    late: Option<Response>,
}

impl Conn {
    /// Wraps a stream.
    pub fn new(stream: UnixStream) -> Self {
        Self { stream, late: None }
    }

    /// The stream (for peer identification).
    pub fn stream(&self) -> &UnixStream {
        &self.stream
    }

    /// Reads the next client message within `timeout`.
    pub async fn recv(&mut self, timeout: Duration) -> Result<ClientMsg, FrameError> {
        match tokio::time::timeout(timeout, read_frame(&mut self.stream)).await {
            Ok(r) => r,
            Err(_) => Err(FrameError::Io(std::io::Error::new(std::io::ErrorKind::TimedOut, "timed out"))),
        }
    }

    /// Sends a message.
    pub async fn send(&mut self, msg: &DaemonMsg) -> Result<(), FrameError> {
        write_frame(&mut self.stream, msg).await
    }

    /// Sends progress; errors are ignored (the final response will fail too).
    pub async fn progress(&mut self, text: &str) {
        let _ = self.send(&DaemonMsg::Progress(text.to_owned())).await;
    }

    /// From here on, answer `response` if the request runs out of time.
    pub(crate) fn on_timeout(&mut self, response: Response) {
        self.late = Some(response);
    }

    /// The answer to a request that ran out of time.
    pub(crate) fn timed_out(&mut self) -> Response {
        self.late
            .take()
            .unwrap_or_else(|| Response::Error { code: ErrorCode::Denied, message: "request timed out".into() })
    }

    /// Sends the final response.
    pub async fn respond(&mut self, r: Response) {
        let _ = self.send(&DaemonMsg::Response(r)).await;
    }
}

#[async_trait]
impl LoginUi for Conn {
    async fn open_url(&mut self, url: &str) -> Result<(), VaultError> {
        self.send(&DaemonMsg::OpenUrl(url.to_owned())).await.map_err(|e| VaultError::Upstream(e.to_string()))
    }

    async fn progress(&mut self, message: &str) -> Result<(), VaultError> {
        self.send(&DaemonMsg::Progress(message.to_owned())).await.map_err(|e| VaultError::Upstream(e.to_string()))
    }

    async fn prompt(&mut self, kind: PromptKind, message: &str) -> Result<SecretValue, VaultError> {
        self.send(&DaemonMsg::Prompt { kind, message: message.to_owned() })
            .await
            .map_err(|e| VaultError::Upstream(e.to_string()))?;
        match self.recv(PROMPT_ANSWER_TIMEOUT).await {
            Ok(ClientMsg::PromptAnswer(v)) => Ok(v),
            Ok(ClientMsg::Request(_)) => Err(VaultError::Invalid("expected a prompt answer".into())),
            Err(e) => Err(VaultError::Upstream(e.to_string())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Accepts with `errors` first and then success; also counts the calls.
    async fn accept_after(errors: &[Errno]) -> (io::Result<()>, usize) {
        let mut calls = 0;
        let result = accept_with(|| {
            calls += 1;
            std::future::ready(errors.get(calls - 1).map_or(Ok(()), |&e| Err(e.into())))
        })
        .await;
        (result, calls)
    }

    #[tokio::test]
    async fn temporary_accept_errors_do_not_end_the_daemon() {
        let errors =
            [Errno::MFILE, Errno::NFILE, Errno::NOBUFS, Errno::NOMEM, Errno::CONNABORTED, Errno::INTR, Errno::MFILE];
        let started = std::time::Instant::now();
        let (result, calls) = accept_after(&errors).await;
        assert!(result.is_ok(), "{result:?}");
        assert_eq!(calls, errors.len() + 1);
        assert!(started.elapsed() >= 5 * ACCEPT_PAUSE, "no busy loop while the system is short of something");
    }

    #[tokio::test]
    async fn other_accept_errors_are_returned() {
        let (result, calls) = accept_after(&[Errno::BADF]).await;
        assert_eq!(result.unwrap_err().raw_os_error(), Some(Errno::BADF.raw_os_error()));
        assert_eq!(calls, 1);
    }
}
