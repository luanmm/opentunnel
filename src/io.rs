use anyhow::Result;
use bytes::{Buf, BufMut, BytesMut};
use std::os::fd::FromRawFd;
use tokio::io::split;
use tokio_util::codec::{Decoder, Encoder, FramedRead, FramedWrite};

use crate::hdlc::HdlcCodec;

use std::io::{self, Read, Write};
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::unix::AsyncFd;
use tokio::io::{AsyncRead, AsyncWrite};

struct AsyncPty {
    inner: AsyncFd<std::fs::File>,
}

impl AsyncPty {
    pub fn new(fd: std::os::unix::io::RawFd) -> io::Result<Self> {
        let file = unsafe { std::fs::File::from_raw_fd(fd) };
        unsafe {
            let flags = libc::fcntl(fd, libc::F_GETFL);
            libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
        }
        Ok(Self {
            inner: AsyncFd::new(file)?,
        })
    }
}

impl AsyncRead for AsyncPty {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            let mut guard = futures::ready!(self.inner.poll_read_ready(cx))?;
            let unfilled = buf.initialize_unfilled();
            match guard.try_io(|inner| inner.get_ref().read(unfilled)) {
                Ok(Ok(len)) => {
                    buf.advance(len);
                    return Poll::Ready(Ok(()));
                }
                Ok(Err(err)) => return Poll::Ready(Err(err)),
                Err(_would_block) => continue,
            }
        }
    }
}

impl AsyncWrite for AsyncPty {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        loop {
            let mut guard = futures::ready!(self.inner.poll_write_ready(cx))?;
            match guard.try_io(|inner| inner.get_ref().write(buf)) {
                Ok(result) => return Poll::Ready(result),
                Err(_would_block) => continue,
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

pub struct TlsPppCodec;

impl Encoder<BytesMut> for TlsPppCodec {
    type Error = std::io::Error;

    fn encode(&mut self, item: BytesMut, dst: &mut BytesMut) -> Result<(), Self::Error> {
        let len = item.len();
        let total_len = len + 6;

        dst.reserve(total_len);
        dst.put_u16(total_len as u16);
        dst.put_u16(0x5050);
        dst.put_u16(len as u16);
        dst.put_slice(&item);

        Ok(())
    }
}

impl Decoder for TlsPppCodec {
    type Item = BytesMut;
    type Error = std::io::Error;

    fn decode(&mut self, src: &mut BytesMut) -> Result<Option<Self::Item>, Self::Error> {
        if src.len() < 6 {
            return Ok(None);
        }

        let total_len = u16::from_be_bytes([src[0], src[1]]) as usize;
        let magic = u16::from_be_bytes([src[2], src[3]]);
        let size = u16::from_be_bytes([src[4], src[5]]) as usize;

        if magic == 0x4854 && src[0..6] == b"HTTP/1"[..] {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Other,
                "Received HTTP error instead of PPP. Check authentication / realm.",
            ));
        }

        if magic != 0x5050 || total_len < 7 || total_len - 6 != size {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "Invalid TLS packet header",
            ));
        }

        if src.len() < total_len {
            // Not enough data yet
            return Ok(None);
        }

        // We have a full packet
        let mut pkt = src.split_to(total_len);
        pkt.advance(6); // Skip the 6-byte header

        Ok(Some(pkt))
    }
}

pub async fn io_loop<S>(tls_stream: S, pty_master_fd: std::os::unix::io::RawFd) -> Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (tls_read, tls_write) = split(tls_stream);

    // Custom AsyncPty using tokio::io::unix::AsyncFd to prevent illegal seeks on standard File wrappers
    let tokio_pty = AsyncPty::new(pty_master_fd)?;
    let (pty_read, pty_write) = split(tokio_pty);

    let mut tls_framed_read = FramedRead::new(tls_read, TlsPppCodec);
    let mut tls_framed_write = FramedWrite::new(tls_write, TlsPppCodec);

    let mut pty_framed_read = FramedRead::new(pty_read, HdlcCodec::new());
    let mut pty_framed_write = FramedWrite::new(pty_write, HdlcCodec::new());

    use futures::sink::SinkExt;
    use futures::stream::StreamExt;

    // TLS Read -> PTY Write
    let tls_to_pty = tokio::spawn(async move {
        while let Some(pkt_res) = tls_framed_read.next().await {
            match pkt_res {
                Ok(pkt) => {
                    // Inspect IP packets on establishment
                    if pkt.len() >= 12
                        && pkt[0] == 0x80
                        && pkt[1] == 0x21
                        && pkt[2] == 0x02
                        && pkt[6] == 0x03
                    {
                        tracing::debug!("Extracting IPs from IPCP configure response...");
                        // In reality, this sets the tunnel interface IPs.
                    }

                    if let Err(e) = pty_framed_write.send(pkt).await {
                        tracing::error!("Error writing HDLC frame to PTY: {}", e);
                        break;
                    }
                }
                Err(e) => {
                    tracing::error!("Error reading TLS packet: {}", e);
                    break;
                }
            }
        }
    });

    // PTY Read -> TLS Write
    let pty_to_tls = tokio::spawn(async move {
        while let Some(frm_res) = pty_framed_read.next().await {
            match frm_res {
                Ok(frm) => {
                    if let Err(e) = tls_framed_write.send(frm).await {
                        tracing::error!("Error writing TLS packet: {}", e);
                        break;
                    }
                }
                Err(e) => {
                    tracing::error!("Error reading HDLC frame from PTY: {}", e);
                    break;
                }
            }
        }
    });

    tokio::select! {
        _ = tls_to_pty => {
            tracing::info!("TLS to PTY loop exited.");
        }
        _ = pty_to_tls => {
            tracing::info!("PTY to TLS loop exited.");
        }
    }

    Ok(())
}
