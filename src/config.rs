use anyhow::{Context, Result};
use clap::{Parser, builder::BoolishValueParser};
use serde::Deserialize;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Parser, Debug, Clone, Default)]
#[command(name = "openfortivpn-rs")]
#[command(about = "A Fortinet SSL VPN client (Rust port)", long_about = None)]
pub struct Args {
    #[arg(short = 'c', long = "config", default_value = "/etc/openfortivpn/config", value_hint = clap::ValueHint::FilePath, help = "Specify a custom configuration file.")]
    pub config_file: Option<PathBuf>,

    #[command(flatten)]
    pub config: Config,
}

#[derive(Parser, Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Config {
    #[arg(value_hint = clap::ValueHint::Hostname)]
    pub host: String,

    #[arg(long, default_value_t = default_port())]
    #[serde(default = "default_port")]
    pub port: u16,

    #[arg(short = 'u', long = "username", value_hint = clap::ValueHint::Username, help = "VPN account username.")]
    pub username: Option<String>,

    #[arg(short = 'p', long = "password", help = "VPN account password.")]
    pub password: Option<String>,

    #[arg(
        long = "saml-login",
        value_name = "PORT",
        help = "Run a http server to handle SAML login requests."
    )]
    pub saml_port: Option<u16>,

    #[arg(long)]
    pub trusted_cert: Option<String>,

    #[arg(long, default_value = "false", action = clap::ArgAction::Set, value_parser = BoolishValueParser::new(), help = "Whether to ask peer ppp server for DNS server addresses and make pppd rewrite /etc/resolv.conf.")]
    pub pppd_use_peerdns: bool,

    #[arg(long, value_hint = clap::ValueHint::FilePath, help = "Set pppd in debug mode and save its logs into <file>.")]
    pub pppd_log: Option<PathBuf>,

    #[arg(long, value_hint = clap::ValueHint::ExecutablePath, help = "Use specified pppd plugin instead of configuring resolver and routes directly.")]
    pub pppd_plugin: Option<PathBuf>,

    #[arg(long, help = "Set the pppd interface name, if supported by pppd.")]
    pub pppd_ifname: Option<String>,

    #[arg(
        long,
        help = "Provides an extra parameter to the ip-up, ip-pre-up and ip-down scripts. See man (8) pppd."
    )]
    pub pppd_ipparam: Option<String>,

    #[arg(
        long,
        help = "Connect to the specified system as defined in /etc/ppp/ppp.conf."
    )]
    pub pppd_system: Option<String>,

    #[arg(long, help = "Bind to interface.")]
    pub ifname: Option<String>,

    #[arg(long, help = "Do not configure routes.")]
    pub no_routes: bool,

    #[arg(long, help = "Do not reconfigure DNS.")]
    pub no_dns: bool,

    #[arg(long, value_hint = clap::ValueHint::ExecutablePath, help = "Use the program to supply a secret instead of asking for it.")]
    pub pinentry: Option<PathBuf>,

    #[arg(short, long, action = clap::ArgAction::Count, help = "Increase verbosity. Can be used multiple times to be even more verbose.")]
    pub verbose: u8,
}

pub fn default_port() -> u16 {
    443
}

impl Config {
    // Parse CLI args only
    pub fn from_cli<I: IntoIterator<Item = String>>(args: I) -> Result<Self> {
        Self::try_parse_from(args).context("Failed to parse CLI arguments")
    }

    // Merge config file into existing config
    pub fn merge_from_path(&mut self, cfg_path: &Path) -> Result<()> {
        if !fs::exists(cfg_path)? {
            return Ok(());
        }

        let content = fs::read_to_string(cfg_path)
            .with_context(|| format!("Failed to read config file {:?}", cfg_path))?;

        for line in content.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue; // Skip comments/empty
            }

            if let Some((k, v)) = line.split_once('=') {
                let k = k.trim();
                let v = v.trim().trim_matches('"');

                match k {
                    "host" => {
                        if self.host.is_empty() {
                            self.host = v.to_string();
                        }
                    }
                    "port" => {
                        if self.port == 443 {
                            self.port = v.parse().unwrap_or(443);
                        }
                    }
                    "username" => {
                        if self.username.is_none() {
                            self.username = Some(v.to_string());
                        }
                    }
                    "password" => {
                        if self.password.is_none() {
                            self.password = Some(v.to_string());
                        }
                    }
                    "saml-port" => {
                        if self.saml_port.is_none() {
                            self.saml_port =
                                Some(v.parse().context("Invalid saml-port in config file")?);
                        }
                    }
                    "trusted-cert" => {} // To be implemented if cert whitelist is used
                    "no-routes" => self.no_routes = v != "0",
                    "no-dns" => self.no_dns = v != "0",
                    "pppd-use-peerdns" => self.pppd_use_peerdns = v != "0",
                    _ => {
                        // ignore unknown for now
                    }
                }
            }
        }

        // Split host:port if needed
        if self.host.contains(':') && self.port == 443 {
            if let Some((h, p)) = self.host.clone().split_once(':') {
                self.host = h.to_string();
                if let Ok(port) = p.parse() {
                    self.port = port;
                }
            }
        }

        Ok(())
    }

    // Original method combining both
    pub fn parse_and_merge() -> Result<Self> {
        let args = Args::parse();

        let mut config = args.config;

        if let Some(path) = &args.config_file {
            config.merge_from_path(path)?;
        }

        Ok(config)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::NamedTempFile;

    fn create_test_config(content: &str) -> NamedTempFile {
        let mut file = NamedTempFile::new().unwrap();
        file.write_all(content.as_bytes()).unwrap();
        file
    }

    #[test]
    fn test_merge_from_path() {
        let config_content = r#"
host=vpn.test.com
port=8443
username=testuser
set-routes=0
"#;
        let config_file = create_test_config(config_content);

        // Start with CLI-provided config (some values set, some defaults)
        let mut config = Config {
            host: String::new(), // empty → should be filled from config
            port: 443,           // default → should be overridden
            username: None,      // None → should be filled
            no_routes: true,     // CLI says true, config says 0 → should stay true (CLI wins)
            ..Default::default()
        };

        config.merge_from_path(config_file.path()).unwrap();

        assert_eq!(config.host, "vpn.test.com");
        assert_eq!(config.port, 8443);
        assert_eq!(config.username, Some("testuser".to_string()));
        assert_eq!(config.no_routes, true); // CLI precedence preserved
    }
}
