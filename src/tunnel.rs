use crate::auth::{auth_get_config, auth_log_in, auth_request_vpn_allocation, auth_saml};
use crate::config::Config;
use crate::http::HttpClient;
use crate::io::io_loop;
use crate::tun_iface::{create_tun_interface, TunConfig};
use anyhow::Result;
use openssl::hash::{hash, MessageDigest};
use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};
use openssl::x509::X509Ref;
use std::pin::Pin;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio_openssl::SslStream;
use tun::AbstractDevice;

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

    // Create TUN interface
    let tun_config = TunConfig {
        name: config.pppd_ifname.clone(),
        mtu: 1354,
        address: Some("169.254.2.1".to_string()),
    };
    let tun_dev = create_tun_interface(&tun_config)?;
    let ifname = tun_dev
        .tun_name()
        .unwrap_or_else(|_| config.pppd_ifname.clone());

    // Apply routes async
    let xml_clone = xml_config.clone();
    let ifname_clone = ifname.clone();
    tokio::spawn(async move {
        for _ in 0..30 {
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;

            if let Ok(out) = std::process::Command::new("/usr/bin/ip")
                .args(&["link", "show", &ifname_clone])
                .output()
            {
                if out.status.success() {
                    let output_str = String::from_utf8_lossy(&out.stdout);
                    if output_str.contains("state UP")
                        || (output_str.contains("state UNKNOWN")
                            && output_str.contains("UP")
                            && output_str.contains("LOWER_UP"))
                    {
                        let _ = crate::ipv4::apply_xml_routes(&xml_clone, &ifname_clone);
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
    io_loop(tunnel_stream, tun_dev).await?;

    Ok(())
}
