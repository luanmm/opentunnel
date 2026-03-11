use crate::auth::{auth_get_config, auth_log_in, auth_request_vpn_allocation, auth_saml};
use crate::config::Config;
use crate::http::HttpClient;
use crate::io::io_loop;
use anyhow::Result;
use openssl::hash::{MessageDigest, hash};
use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};
use openssl::x509::X509Ref;
use std::pin::Pin;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio_openssl::SslStream;

/// Calcula digest SHA-256 do certificado
pub fn calculate_cert_digest(cert: &X509Ref) -> String {
    let der = cert.to_der().unwrap_or_default();
    let digest =
        hash(MessageDigest::sha256(), &der).expect("Could not calculate certificate digest.");

    digest
        .iter()
        .map(|b| format!("{:02x}", b))
        .collect::<Vec<_>>()
        .join("")
}

/// Verifica se o digest do certificado corresponde ao esperado
pub fn verify_certificate_with_trusted_digest(cert: &X509Ref, expected_digest: &str) -> bool {
    let cert_digest = calculate_cert_digest(cert);

    let normalized_expected = expected_digest.replace(":", "").to_uppercase();
    let normalized_cert = cert_digest.replace(":", "").to_uppercase();

    normalized_expected == normalized_cert
}

pub async fn ssl_connect(config: &Config) -> Result<SslStream<TcpStream>> {
    let mut builder = SslConnector::builder(SslMethod::tls())?;

    if let Some(ref trusted_digest) = config.trusted_cert {
        // Configurar verificação customizada
        builder.set_verify(SslVerifyMode::PEER);

        // Adicionar callback de verificação
        let trusted_digest = trusted_digest.clone();
        builder.set_verify_callback(SslVerifyMode::PEER, move |preverify_ok, x509_ctx| {
            if preverify_ok {
                return true;
            }

            // Tentar validação com trusted-cert
            if let Some(cert) = x509_ctx.current_cert() {
                let valid_digest = verify_certificate_with_trusted_digest(cert, &trusted_digest);

                if valid_digest {
                    tracing::debug!("Certificado validado via trusted-cert");
                    return true;
                }
            }

            tracing::warn!("Falha na verificação do certificado");
            false
        });
    }

    let connector = builder.build();
    let stream = TcpStream::connect((config.host.as_str(), config.port)).await?;

    let ssl = connector.configure()?.into_ssl(&config.host)?;
    let mut ssl_stream = SslStream::new(ssl, stream)?;

    // Perform handshake
    Pin::new(&mut ssl_stream)
        .connect()
        .await
        .map_err(|e| anyhow::anyhow!("TLS handshake failed: {}", e))?;

    Ok(ssl_stream)
}

pub fn get_ifname(config: &Config) -> String {
    if let Some(ifname) = &config.ifname {
        return ifname.to_string();
    }

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos() as u64;

    return format!("otvpn{:08x}", nanos);
}

pub async fn run_tunnel(config: &Config) -> Result<()> {
    tracing::info!("Connecting to {}:{}", config.host, config.port);

    let client = HttpClient::new(config.host.clone(), config.port);

    let stream = ssl_connect(config).await?;
    client.set_stream(stream).await?;

    if let Some(port) = config.saml_port {
        let uri = format!(
            "https://{}:{}/remote/saml/start?redirect=1",
            config.host, config.port
        );

        let saml_session_id = auth_saml(&uri, port).await?;
        tracing::info!("Received SAML Session ID.");

        let auth_uri = format!(
            "/remote/saml/auth_id?id={}",
            urlencoding::encode(&saml_session_id)
        );
        let _res = client
            .send_request(hyper::Method::GET, &auth_uri, String::new())
            .await?;
        // The cookie jar will automatically store the SVPNCOOKIE from the response headers
        tracing::info!("SAML authentication completed.");
    } else {
        auth_log_in(&client, config).await?;
    }

    auth_request_vpn_allocation(&client).await?;
    tracing::info!("Authenticated and VPN allocated.");

    let stream2 = ssl_connect(config).await?;
    client.set_stream(stream2).await?;

    let xml_config = auth_get_config(&client).await?;
    tracing::info!("Configuration fetched.");

    // Spawn PPPD
    let pty_master = spawn_pppd(config)?;
    tracing::info!("Spawning PPPD...");

    let ifname = get_ifname(config);

    // Apply routes async
    let xml_clone = xml_config.clone();
    tokio::spawn(async move {
        for _ in 0..30 {
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;

            if let Ok(out) = std::process::Command::new("ip")
                .args(&["link", "show", &ifname])
                .output()
            {
                if out.status.success() {
                    let output_str = String::from_utf8_lossy(&out.stdout);
                    if output_str.contains("state UP")
                        || (output_str.contains("state UNKNOWN")
                            && output_str.contains("UP")
                            && output_str.contains("LOWER_UP"))
                    {
                        let _ = crate::ipv4::apply_xml_routes(&xml_clone, &ifname);
                        break;
                    }

                    tracing::debug!("Aguardando ativação da interface de rede...");
                }
            }
        }
    });

    // Tunnel Stream
    let mut tunnel_stream = ssl_connect(config).await?;
    let cookie = client.get_cookie("SVPNCOOKIE").await.unwrap_or_default();

    let req = format!(
        "GET /remote/sslvpn-tunnel HTTP/1.1\r\nHost: sslvpn\r\nCookie: SVPNCOOKIE={}\r\n\r\n",
        cookie
    );
    tunnel_stream.write_all(req.as_bytes()).await?;
    tracing::info!("Switching to tunneling mode...");

    // IO Loop
    io_loop(tunnel_stream, pty_master).await?;

    Ok(())
}

fn spawn_pppd(config: &Config) -> Result<std::os::unix::io::RawFd> {
    use nix::pty::{ForkptyResult, forkpty};
    use nix::unistd::execv;
    use std::ffi::CString;
    use std::os::fd::IntoRawFd;

    match unsafe { forkpty(None, None) } {
        Ok(ForkptyResult::Parent { child, master }) => {
            tracing::debug!("PPPD spawned with PID {}", child);
            Ok(master.into_raw_fd())
        }
        Ok(ForkptyResult::Child) => {
            let pppd_path = CString::new("/usr/sbin/pppd").unwrap();
            let mut args = vec![
                pppd_path.clone(),
                CString::new("230400").unwrap(),
                CString::new(":169.254.2.1").unwrap(),
                CString::new("noipdefault").unwrap(),
                CString::new("ipcp-accept-local").unwrap(),
                CString::new("noaccomp").unwrap(),
                CString::new("noauth").unwrap(),
                CString::new("default-asyncmap").unwrap(),
                CString::new("nopcomp").unwrap(),
                CString::new("receive-all").unwrap(),
                CString::new("nodefaultroute").unwrap(),
                CString::new("nodetach").unwrap(),
                CString::new("lcp-max-configure").unwrap(),
                CString::new("40").unwrap(),
                CString::new("mru").unwrap(),
                CString::new("1354").unwrap(),
            ];

            if config.pppd_use_peerdns {
                args.push(CString::new("usepeerdns").unwrap());
            }

            if let Some(log) = &config.pppd_log
                && let Some(path) = log.to_str()
            {
                args.push(CString::new("debug").unwrap());
                args.push(CString::new("logfile").unwrap());
                args.push(CString::new(path).unwrap());
            } else {
                /*
                 * pppd defaults to logging to fd=1, clobbering the
                 * actual PPP data
                 */
                args.push(CString::new("logfd").unwrap());
                args.push(CString::new("2").unwrap());
            }

            if let Some(plugin) = &config.pppd_plugin
                && let Some(path) = plugin.to_str()
            {
                args.push(CString::new("plugin").unwrap());
                args.push(CString::new(path).unwrap());
            }

            if let Some(ipparam) = &config.pppd_ipparam {
                args.push(CString::new("ipparam").unwrap());
                args.push(CString::new(ipparam.to_string()).unwrap());
            }

            if let Some(ifname) = &config.pppd_ifname {
                args.push(CString::new("ifname").unwrap());
                args.push(CString::new(ifname.to_string()).unwrap());
            }

            if let Some(system) = &config.pppd_system {
                args.push(CString::new("system").unwrap());
                args.push(CString::new(system.to_string()).unwrap());
            }

            let _ = execv(&pppd_path, &args);
            std::process::exit(1);
        }
        Err(e) => anyhow::bail!("forkpty failed: {}", e),
    }
}
