use anyhow::{Context, Result};
use tun::{AsyncDevice, Configuration};

/// Configuração da interface TUN
pub struct TunConfig {
    pub name: String,
    pub mtu: u16,
    pub address: Option<String>,
}

impl Default for TunConfig {
    fn default() -> Self {
        Self {
            name: "ppp0".to_string(),
            mtu: 1354,
            address: Some("169.254.2.1".to_string()),
        }
    }
}

/// Cria e configura uma interface TUN
pub fn create_tun_interface(config: &TunConfig) -> Result<AsyncDevice> {
    let mut tun_config = Configuration::default();

    tun_config.tun_name(&config.name).mtu(config.mtu).up();

    if let Some(ref addr) = config.address {
        tun_config.address(addr);
    }

    #[cfg(target_os = "linux")]
    tun_config.platform_config(|config| {
        config.ensure_root_privileges(true);
    });

    let dev = tun::create_as_async(&tun_config).context("Failed to create TUN interface")?;

    tracing::info!("TUN interface '{}' created", config.name);

    Ok(dev)
}

// /// Wrapper para AsyncDevice implementar AsyncRead/AsyncWrite
// pub struct TunWrapper {
//     inner: AsyncDevice,
// }

// impl TunWrapper {
//     pub fn new(inner: AsyncDevice) -> Self {
//         Self { inner }
//     }

//     pub fn name(&self) -> Result<String> {
//         self.inner
//             .tun_name()
//             .context("Failed to get interface name")
//     }
// }

// impl AsyncRead for TunWrapper {
//     fn poll_read(
//         mut self: Pin<&mut Self>,
//         cx: &mut TaskContext<'_>,
//         buf: &mut ReadBuf<'_>,
//     ) -> Poll<io::Result<()>> {
//         let before = buf.remaining();

//         match Pin::new(&mut self.inner).poll_read(cx, buf) {
//             Poll::Ready(Ok(())) => {
//                 let read = before - buf.remaining();
//                 if read == 0 {
//                     Poll::Ready(Ok(()))
//                 } else {
//                     Poll::Ready(Ok(()))
//                 }
//             }
//             Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
//             Poll::Pending => Poll::Pending,
//         }
//     }
// }

// impl AsyncWrite for TunWrapper {
//     fn poll_write(
//         mut self: Pin<&mut Self>,
//         cx: &mut TaskContext<'_>,
//         buf: &[u8],
//     ) -> Poll<io::Result<usize>> {
//         Pin::new(&mut self.inner).poll_write(cx, buf)
//     }

//     fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
//         Pin::new(&mut self.inner).poll_flush(cx)
//     }

//     fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
//         Pin::new(&mut self.inner).poll_shutdown(cx)
//     }
// }
