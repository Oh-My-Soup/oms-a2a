//! Bounded incremental Server-Sent Events (SSE) parser over live `hyper::body::Incoming`
//! streams with immediate cancellation when dropped.

use std::collections::VecDeque;

use http_body_util::BodyExt as _;

use crate::{error::A2aError, transport::StreamingHttpResponse};

/// Default maximum buffered bytes for a single SSE event payload (4 MiB).
pub const DEFAULT_MAX_SSE_EVENT_BYTES: usize = 4 * 1024 * 1024;

/// Incremental, bounded SSE event reader yielding raw `data` payload strings one event at a time.
pub(crate) struct SseEventReader {
    response: StreamingHttpResponse,
    raw_buf: Vec<u8>,
    data_lines: Vec<String>,
    pending_events: VecDeque<String>,
    max_event_bytes: usize,
    eof: bool,
}

impl SseEventReader {
    pub(crate) fn new(response: StreamingHttpResponse, max_event_bytes: usize) -> Self {
        Self {
            response,
            raw_buf: Vec::new(),
            data_lines: Vec::new(),
            pending_events: VecDeque::new(),
            max_event_bytes: max_event_bytes.max(1_024),
            eof: false,
        }
    }

    /// Read the next complete SSE `data` payload, returning `Ok(None)` cleanly at EOF.
    pub(crate) async fn next_data(&mut self) -> Result<Option<String>, A2aError> {
        loop {
            if let Some(ready) = self.pending_events.pop_front() {
                return Ok(Some(ready));
            }
            if self.eof {
                return Ok(None);
            }

            match self.response.body.frame().await {
                Some(Ok(frame)) => {
                    if let Ok(chunk) = frame.into_data() {
                        let next_len =
                            self.raw_buf.len().checked_add(chunk.len()).ok_or_else(|| {
                                A2aError::payload_too_large(
                                    "SSE stream line buffer overflow",
                                    self.max_event_bytes,
                                )
                            })?;
                        if next_len > self.max_event_bytes {
                            return Err(A2aError::payload_too_large(
                                "SSE event exceeds maximum permitted frame size",
                                self.max_event_bytes,
                            ));
                        }
                        self.raw_buf.extend_from_slice(&chunk);
                        self.drain_complete_lines()?;
                    }
                }
                Some(Err(err)) => {
                    return Err(A2aError::Internal {
                        message: format!("SSE stream transport error: {err}"),
                    });
                }
                None => {
                    self.eof = true;
                    if !self.raw_buf.is_empty() {
                        let tail = std::mem::take(&mut self.raw_buf);
                        self.process_line(&tail)?;
                    }
                    self.flush_event();
                }
            }
        }
    }

    fn drain_complete_lines(&mut self) -> Result<(), A2aError> {
        while let Some(pos) = self.raw_buf.iter().position(|byte| *byte == b'\n') {
            let line_end = if pos > 0 && self.raw_buf.get(pos.saturating_sub(1)) == Some(&b'\r') {
                pos.saturating_sub(1)
            } else {
                pos
            };
            let line_bytes = self.raw_buf.get(..line_end).unwrap_or(&[]).to_vec();
            let drain_to = pos.saturating_add(1).min(self.raw_buf.len());
            self.raw_buf.drain(..drain_to);
            self.process_line(&line_bytes)?;
        }
        Ok(())
    }

    fn process_line(&mut self, line_bytes: &[u8]) -> Result<(), A2aError> {
        if line_bytes.is_empty() {
            self.flush_event();
            return Ok(());
        }
        let line = std::str::from_utf8(line_bytes)
            .map_err(|_| A2aError::codec("SSE stream contained invalid UTF-8"))?;
        if line.starts_with(':') {
            return Ok(());
        }
        let (field, value) = match line.split_once(':') {
            Some((name, rest)) => (name, rest.strip_prefix(' ').unwrap_or(rest)),
            None => (line, ""),
        };
        if field == "data" {
            let accumulated: usize = self.data_lines.iter().map(String::len).sum();
            let next_total = accumulated
                .checked_add(value.len())
                .and_then(|val| val.checked_add(1))
                .ok_or_else(|| {
                    A2aError::payload_too_large(
                        "SSE event data size overflow",
                        self.max_event_bytes,
                    )
                })?;
            if next_total > self.max_event_bytes {
                return Err(A2aError::payload_too_large(
                    "SSE event data exceeds maximum permitted frame size",
                    self.max_event_bytes,
                ));
            }
            self.data_lines.push(value.to_owned());
        }
        Ok(())
    }

    fn flush_event(&mut self) {
        if !self.data_lines.is_empty() {
            let combined = self.data_lines.join("\n");
            self.data_lines.clear();
            self.pending_events.push_back(combined);
        }
    }
}
