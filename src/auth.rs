use crate::config::Config;
use crate::http::HttpClient;
use anyhow::{Result, bail};
use axum::{
    Router,
    extract::{Query, State},
    response::Html,
    routing::get,
};
use nix::unistd::{Uid, User};
use serde::Deserialize;
use std::{
    fs,
    io::{BufRead, BufReader},
    process::Command,
};
use tokio::sync::oneshot;

pub async fn auth_log_in(client: &HttpClient, config: &Config) -> Result<()> {
    let mut body = String::new();
    if let Some(user) = &config.username {
        body.push_str(&format!("ajax=1&username={}", urlencoding::encode(user)));
    }
    if let Some(pass) = &config.password {
        body.push_str(&format!("&credential={}", urlencoding::encode(pass)));
    }

    // In C logic auth.c: it posts to /remote/logincheck
    let res = client
        .send_request(hyper::Method::POST, "/remote/logincheck", body)
        .await?;
    let res_str = String::from_utf8_lossy(&res);
    tracing::debug!("Logincheck response: {}", res_str);

    if !res_str.contains("ret=1") {
        bail!("Login failed");
    }

    Ok(())
}

pub async fn auth_request_vpn_allocation(client: &HttpClient) -> Result<()> {
    // Usually GET /remote/fortisslvpn
    let _res = client
        .send_request(hyper::Method::GET, "/remote/fortisslvpn", String::new())
        .await?;
    tracing::debug!("VPN allocation requested.");
    Ok(())
}

#[derive(Deserialize)]
struct SamlQuery {
    id: String,
}

fn get_login_uid(pid: u32) -> Result<u32> {
    let path = format!("/proc/{}/loginuid", pid);

    let content = fs::read_to_string(path)?;

    let uid = content.trim().parse::<u32>()?;

    Ok(uid)
}

fn get_process_owner(pid: u32) -> Result<u32> {
    let status_path = format!("/proc/{}/status", pid);
    let file = fs::File::open(status_path)?;
    let reader = BufReader::new(file);

    for line in reader.lines() {
        let line = line?;
        if line.starts_with("Uid:") {
            // Format: "Uid:    real    effective    saved    filesystem"
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 2 {
                let uid = parts[1].parse::<u32>()?;
                return Ok(uid);
            }
        }
    }

    bail!("UID not found")
}

fn find_original_user() -> Result<u32> {
    let mut current_pid = std::process::id();

    // First try loginuid
    if let Ok(uid) = get_login_uid(current_pid) {
        if uid != u32::MAX {
            return Ok(uid);
        }
    }

    // Fall back to traversing parent chain
    loop {
        let stat_path = format!("/proc/{}/stat", current_pid);
        let content = fs::read_to_string(stat_path)?;
        let parts: Vec<&str> = content.split_whitespace().collect();

        if parts.len() < 4 {
            break;
        }

        // parts[3] is the parent PID
        let ppid = parts[3].parse::<u32>()?;

        if ppid == 1 || ppid == 0 {
            // Reached init or kernel, can't go further
            break;
        }

        // Check if this parent has a different UID
        if let Ok(uid) = get_process_owner(ppid) {
            if uid != 0 {
                // Found a non-root user
                return Ok(uid);
            }
        }

        current_pid = ppid;
    }

    bail!("Could not find original user")
}

pub async fn auth_saml(uri: &str, port: u16) -> Result<String> {
    let (tx, rx) = oneshot::channel();

    // Using a Mutex in an Arc to ensure tx can be mutated on route access
    // but Option prevents moving an already consumed sender.
    let state = std::sync::Arc::new(tokio::sync::Mutex::new(Some(tx)));

    let app = Router::new()
        .route("/", get(saml_callback))
        .with_state(state);

    let listener = tokio::net::TcpListener::bind(format!("127.0.0.1:{}", port)).await?;
    tracing::info!("Listening for SAML login on port {}", port);

    // We run the axum server and automatically shut it down when `rx` receives the ID.
    // To do this, we spawn the server using the `.with_graceful_shutdown` binding.
    let (shutdown_tx, shutdown_rx) = oneshot::channel();

    let server = axum::serve(listener, app).with_graceful_shutdown(async move {
        let _ = shutdown_rx.await;
    });

    let server_task = tokio::spawn(async move {
        if let Err(e) = server.await {
            tracing::error!("SAML server error: {}", e);
        }
    });

    let uid = find_original_user().unwrap();
    let user = User::from_uid(Uid::from_raw(uid)).unwrap().unwrap();

    tracing::debug!(
        "Trying to open default browser as user \"{}\"...",
        user.name
    );

    let status = Command::new("/usr/bin/systemd-run")
        .arg("--quiet")
        .arg("--pipe")
        .arg("--wait")
        .arg("--user")
        .arg("--machine")
        .arg(format!("{}@.host", user.name))
        .arg("/usr/bin/open")
        .arg(uri)
        .status()?;

    if !status.success() {
        tracing::error!(
            "Could not open default browser. Please login at: \"{}\".",
            uri
        );
    }

    // Wait for the ID
    let saml_session_id = match rx.await {
        Ok(id) => id,
        Err(_) => bail!("SAML listener closed without receiving an ID"),
    };

    // Shut down the server
    let _ = shutdown_tx.send(());
    let _ = server_task.await;

    Ok(saml_session_id)
}

async fn saml_callback(
    State(tx_state): State<std::sync::Arc<tokio::sync::Mutex<Option<oneshot::Sender<String>>>>>,
    Query(query): Query<SamlQuery>,
) -> Html<&'static str> {
    let mut tx_opt = tx_state.lock().await;
    if let Some(tx) = tx_opt.take() {
        let _ = tx.send(query.id);
    }

    Html(
        "<!DOCTYPE html>
        <html><body>
        SAML session id received from Fortinet server. VPN will be established...<br>\r\n
        You may close this browser tab now.<br>\r\n
        <script>\r\n
        window.setTimeout(() => { window.close(); }, 5000);\r\n
        document.write(\"<br>This window will close automatically in 5 seconds.\");\r\n
        </script>\r\n
        </body></html>",
    )
}

pub async fn auth_get_config(client: &HttpClient) -> Result<String> {
    let res = client
        .send_request(hyper::Method::GET, "/remote/fortisslvpn_xml", String::new())
        .await?;
    let res_str = String::from_utf8_lossy(&res).into_owned();
    tracing::debug!("VPN config XML: {}", res_str);
    Ok(res_str)
}
