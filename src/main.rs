pub mod auth;
pub mod config;
pub mod hdlc;
pub mod http;
pub mod io;
pub mod ipv4;
pub mod tun_iface;
pub mod tunnel;

use anyhow::Result;
use nix::unistd::Uid;
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};

#[tokio::main]
async fn main() -> Result<()> {
    if !cfg!(debug_assertions) && !Uid::effective().is_root() {
        panic!("You must run this executable with root permissions");
    }

    let config = config::Config::parse_and_merge()?;
    println!("Starting openfortivpn-rs with config: {:?}", config);

    let filter = match config.verbose {
        0 => "warn,openfortivpn=info,reqwest=info",
        1 => "info,openfortivpn=debug,reqwest=debug",
        2 => "debug,openfortivpn=trace,reqwest=trace",
        _ => "trace",
    };

    tracing_subscriber::registry()
        .with(tracing_subscriber::EnvFilter::new(filter))
        .with(tracing_subscriber::fmt::layer())
        .init();

    tunnel::run_tunnel(&config).await?;

    Ok(())
}
