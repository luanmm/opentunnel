use anyhow::{Result, bail};
use cookie::CookieJar;
use http_body_util::{BodyExt, Full};
use hyper::Request;
use hyper::body::Bytes;
use hyper::client::conn::http1::{SendRequest, handshake};
use hyper_util::rt::TokioIo;
use std::sync::Arc;
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tokio_openssl::SslStream;

pub struct HttpClient {
    host: String,
    port: u16,
    cookie_jar: Arc<Mutex<CookieJar>>,
    sender: Mutex<Option<SendRequest<Full<Bytes>>>>,
}

impl HttpClient {
    pub fn new(host: String, port: u16) -> Self {
        Self {
            host,
            port,
            cookie_jar: Arc::new(Mutex::new(CookieJar::new())),
            sender: Mutex::new(None),
        }
    }

    pub async fn set_stream(&self, stream: SslStream<TcpStream>) -> Result<()> {
        let (sender, conn) = handshake(TokioIo::new(stream)).await?;
        tokio::spawn(async move {
            if let Err(e) = conn.await {
                tracing::error!("Connection error: {}", e);
            }
        });

        let mut s = self.sender.lock().await;
        *s = Some(sender);
        Ok(())
    }

    pub async fn send_request(
        &self,
        method: hyper::Method,
        uri: &str,
        body: String,
    ) -> Result<Bytes> {
        let mut sender_guard = self.sender.lock().await;
        let sender = match &mut *sender_guard {
            Some(s) => s,
            None => bail!("HTTP client has no active stream"),
        };

        let mut builder = hyper::Request::<()>::builder()
            .method(method)
            .uri(format!("https://{}:{}{}", self.host, self.port, uri))
            .header("Host", format!("{}:{}", self.host, self.port))
            .header("User-Agent", "SVPNCOOKIE");

        let mut jar = self.cookie_jar.lock().await;

        // Add cookies to request
        let cookies: Vec<String> = jar
            .iter()
            .map(|c| format!("{}={}", c.name(), c.value()))
            .collect();
        if !cookies.is_empty() {
            builder = builder.header("Cookie", cookies.join("; "));
        }

        let request: Request<Full<Bytes>> = builder.body(Full::new(Bytes::from(body)))?;

        let response: hyper::Response<hyper::body::Incoming> = sender.send_request(request).await?;

        // Extract Set-Cookie headers
        for v in response.headers().get_all("Set-Cookie").into_iter() {
            if let Ok(s) = v.to_str() {
                if let Ok(c) = cookie::Cookie::parse(s.to_string()) {
                    let owned_cookie: cookie::Cookie<'static> = c.into_owned();
                    jar.add_original(owned_cookie);
                }
            }
        }

        let status = response.status();
        let body_bytes: Bytes = response.into_body().collect().await?.to_bytes();

        if !status.is_success() {
            bail!(
                "HTTP request to {} failed with status {}: {:?}",
                uri,
                status,
                body_bytes
            );
        }

        Ok(body_bytes)
    }

    pub async fn get_cookie(&self, name: &str) -> Option<String> {
        let jar = self.cookie_jar.lock().await;
        jar.get(name).map(|c| c.value().to_string())
    }
}
