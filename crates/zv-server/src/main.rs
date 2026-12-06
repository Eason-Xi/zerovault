use std::net::SocketAddr;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tracing_subscriber::{fmt, prelude::*, EnvFilter};
use zv_server::{build_router, AppState, ServerConfig};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    if std::env::args().any(|a| a == "--healthcheck") {
        let ok = run_healthcheck().await;
        std::process::exit(if ok { 0 } else { 1 });
    }

    tracing_subscriber::registry()
        .with(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "zv_server=info,tower_http=info".into()),
        )
        .with(fmt::layer())
        .init();

    let config = ServerConfig::from_env()?;
    let bind_addr = config.bind_addr.clone();
    let state = AppState::with_sqlite(config).await?;
    let app = build_router(state);

    let listener = tokio::net::TcpListener::bind(&bind_addr).await?;
    let local_addr = listener.local_addr()?;
    tracing::info!(addr = %local_addr, "zerovault_server_listening");

    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await?;

    Ok(())
}

async fn run_healthcheck() -> bool {
    let bind = std::env::var("ZV_BIND").unwrap_or_else(|_| "127.0.0.1:8080".to_string());
    let target = if let Some(rest) = bind.strip_prefix("0.0.0.0:") {
        format!("127.0.0.1:{rest}")
    } else if let Some(rest) = bind.strip_prefix("[::]:") {
        format!("[::1]:{rest}")
    } else {
        bind
    };

    let Ok(Ok(mut stream)) =
        tokio::time::timeout(Duration::from_secs(3), tokio::net::TcpStream::connect(&target)).await
    else {
        return false;
    };

    if stream
        .write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .is_err()
    {
        return false;
    }

    let mut buf = [0u8; 256];
    let Ok(Ok(n)) = tokio::time::timeout(Duration::from_secs(3), stream.read(&mut buf)).await
    else {
        return false;
    };

    let head = String::from_utf8_lossy(&buf[..n]);
    head.starts_with("HTTP/1.1 200") || head.starts_with("HTTP/1.0 200")
}

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
    tracing::info!("zerovault_server_shutting_down");
}
