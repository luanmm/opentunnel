use anyhow::Result;
use bytes::{Buf, BufMut, BytesMut};
use tokio::io::split;
use tokio_util::codec::{Decoder, Encoder, FramedRead, FramedWrite};
use tun::AsyncDevice;

use crate::hdlc::HdlcCodec;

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

pub async fn io_loop<S>(tls_stream: S, tun_wrapper: AsyncDevice) -> Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (tls_read, tls_write) = split(tls_stream);
    let (tun_read, tun_write) = split(tun_wrapper);

    let mut tls_framed_read = FramedRead::new(tls_read, TlsPppCodec);
    let mut tls_framed_write = FramedWrite::new(tls_write, TlsPppCodec);
    let mut tun_framed_read = FramedRead::new(tun_read, HdlcCodec::new());
    let mut tun_framed_write = FramedWrite::new(tun_write, HdlcCodec::new());

    use futures::sink::SinkExt;
    use futures::stream::StreamExt;

    // TLS Read -> TUN Write
    let tls_to_tun = tokio::spawn(async move {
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

                    if let Err(e) = tun_framed_write.send(pkt).await {
                        tracing::error!("Error writing HDLC frame to TUN: {}", e);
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

    // TUN Read -> TLS Write
    let tun_to_tls = tokio::spawn(async move {
        while let Some(frm_res) = tun_framed_read.next().await {
            match frm_res {
                Ok(frm) => {
                    if let Err(e) = tls_framed_write.send(frm).await {
                        tracing::error!("Error writing TLS packet: {}", e);
                        break;
                    }
                }
                Err(e) => {
                    tracing::error!("Error reading HDLC frame from TUN: {}", e);
                    break;
                }
            }
        }
    });

    tokio::select! {
        _ = tls_to_tun => {
            tracing::info!("TLS to TUN loop exited.");
        }
        _ = tun_to_tls => {
            tracing::info!("TUN to TLS loop exited.");
        }
    }

    Ok(())
}
