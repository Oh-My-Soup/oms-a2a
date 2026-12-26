//! Streaming `http_body::Body` adapter supporting unary responses, live Server-Sent Events
//! (SSE), and HTTP/2 gRPC server-streaming with trailing headers.

use std::{
    convert::Infallible,
    pin::Pin,
    task::{Context, Poll},
};

use bytes::Bytes;
use http::{Response, StatusCode, header};
use http_body::{Body, Frame};
use tokio::sync::mpsc;

use crate::{HEADER_A2A_EXTENSIONS, error::A2aError, model::StreamResponse, runtime::TaskStream};

/// Bounded channel capacity for in-flight SSE / gRPC streaming frames per client stream.
pub const STREAM_BODY_CHANNEL_CAPACITY: usize = 32;

/// HTTP response body supporting either an immediate buffered payload or a streaming channel of
/// data and HTTP/2 trailer frames.
pub struct ChannelBody {
    inner: ChannelBodyInner,
}

enum ChannelBodyInner {
    Once(Option<Bytes>),
    Stream(mpsc::Receiver<Frame<Bytes>>),
}

impl ChannelBody {
    /// Construct an empty response body.
    pub const fn empty() -> Self {
        Self {
            inner: ChannelBodyInner::Once(None),
        }
    }

    /// Construct a single-chunk buffered response body.
    pub fn from_bytes(bytes: impl Into<Bytes>) -> Self {
        let buf = bytes.into();
        if buf.is_empty() {
            Self::empty()
        } else {
            Self {
                inner: ChannelBodyInner::Once(Some(buf)),
            }
        }
    }

    /// Construct a streaming body backed by an `mpsc::Receiver` yielding data and trailer frames.
    pub const fn from_receiver(rx: mpsc::Receiver<Frame<Bytes>>) -> Self {
        Self {
            inner: ChannelBodyInner::Stream(rx),
        }
    }
}

impl Body for ChannelBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        match &mut this.inner {
            ChannelBodyInner::Once(slot) => {
                Poll::Ready(slot.take().map(|buf| Ok(Frame::data(buf))))
            }
            ChannelBodyInner::Stream(rx) => match rx.poll_recv(cx) {
                Poll::Ready(Some(frame)) => Poll::Ready(Some(Ok(frame))),
                Poll::Ready(None) => Poll::Ready(None),
                Poll::Pending => Poll::Pending,
            },
        }
    }

    fn is_end_stream(&self) -> bool {
        matches!(&self.inner, ChannelBodyInner::Once(None))
    }
}

/// Spawn a live Server-Sent Events (`text/event-stream`) HTTP response draining `stream` and
/// encoding each [`StreamResponse`] with `format_event`.
pub(crate) fn spawn_sse_response<F, E>(
    mut stream: TaskStream,
    format_event: F,
    format_error: E,
    hsts_value: Option<&str>,
    activated_extensions: Option<&str>,
) -> Response<ChannelBody>
where
    F: Fn(StreamResponse) -> Result<String, A2aError> + Send + 'static,
    E: Fn(A2aError) -> String + Send + 'static,
{
    let (tx, rx) = mpsc::channel::<Frame<Bytes>>(STREAM_BODY_CHANNEL_CAPACITY);

    tokio::spawn(async move {
        loop {
            match stream.next_event().await {
                Ok(Some(event)) => {
                    let payload = match format_event(event) {
                        Ok(json) => format!("data: {json}\n\n"),
                        Err(err) => format!("data: {}\n\n", format_error(err)),
                    };
                    if tx.send(Frame::data(Bytes::from(payload))).await.is_err() {
                        break;
                    }
                }
                Ok(None) => break,
                Err(err) => {
                    let payload = format!("data: {}\n\n", format_error(err));
                    if tx.send(Frame::data(Bytes::from(payload))).await.is_err() {
                        break;
                    }
                    break;
                }
            }
        }
    });

    let mut builder = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/event-stream")
        .header(header::CACHE_CONTROL, "no-cache");
    if let Some(hsts) = hsts_value {
        builder = builder.header(header::STRICT_TRANSPORT_SECURITY, hsts);
    }
    if let Some(exts) = activated_extensions {
        builder = builder.header(HEADER_A2A_EXTENSIONS, exts);
    }
    builder
        .body(ChannelBody::from_receiver(rx))
        .unwrap_or_else(|_| Response::new(ChannelBody::empty()))
}
