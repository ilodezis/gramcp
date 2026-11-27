use std::error::Error;
use std::sync::Arc;

use tokio::io::{AsyncRead, AsyncWrite};

use crate::accounts::AccountRegistry;
use crate::backend::TelegramBackend;
use crate::mcp::server::GramcpServer;
use crate::security::PolicyEngine;

/// Serves single-account MCP over standard input/output streams (`stdin` / `stdout`).
pub async fn serve_stdio<B: TelegramBackend + 'static>(
    policy: Arc<PolicyEngine<B>>,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    serve_stdio_registry(Arc::new(AccountRegistry::single(policy))).await
}

/// Serves multi-account MCP over standard input/output streams (`stdin` / `stdout`),
/// handling Ctrl+C and Unix SIGTERM cleanly and disconnecting all backends on exit.
pub async fn serve_stdio_registry<B: TelegramBackend + 'static>(
    registry: Arc<AccountRegistry<B>>,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    let (reader, writer) = rmcp::transport::io::stdio();
    serve_io_registry_with_shutdown(registry, reader, writer, stdio_shutdown_signal()).await
}

/// Serves single-account MCP over arbitrary asynchronous reader/writer streams (used by stdio and tests).
pub async fn serve_io<B, R, W>(
    policy: Arc<PolicyEngine<B>>,
    reader: R,
    writer: W,
) -> Result<(), Box<dyn Error + Send + Sync>>
where
    B: TelegramBackend + 'static,
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    serve_io_registry(Arc::new(AccountRegistry::single(policy)), reader, writer).await
}

/// Serves multi-account MCP over arbitrary asynchronous reader/writer streams.
pub async fn serve_io_registry<B, R, W>(
    registry: Arc<AccountRegistry<B>>,
    reader: R,
    writer: W,
) -> Result<(), Box<dyn Error + Send + Sync>>
where
    B: TelegramBackend + 'static,
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    serve_io_registry_inner(
        registry,
        reader,
        writer,
        std::future::pending::<()>(),
        false,
    )
    .await
}

/// Serves multi-account MCP over arbitrary streams until EOF or `shutdown` resolves, then cancels
/// the running service and disconnects all backends in `registry`.
pub async fn serve_io_registry_with_shutdown<B, R, W, F>(
    registry: Arc<AccountRegistry<B>>,
    reader: R,
    writer: W,
    shutdown: F,
) -> Result<(), Box<dyn Error + Send + Sync>>
where
    B: TelegramBackend + 'static,
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
    F: std::future::Future<Output = ()> + Send,
{
    serve_io_registry_inner(registry, reader, writer, shutdown, true).await
}

async fn serve_io_registry_inner<B, R, W, F>(
    registry: Arc<AccountRegistry<B>>,
    reader: R,
    writer: W,
    shutdown: F,
    disconnect_on_exit: bool,
) -> Result<(), Box<dyn Error + Send + Sync>>
where
    B: TelegramBackend + 'static,
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
    F: std::future::Future<Output = ()> + Send,
{
    let server = GramcpServer::with_registry(Arc::clone(&registry));
    let running = rmcp::serve_server(server, (reader, writer)).await?;
    let ct = running.cancellation_token();
    let wait_fut = running.waiting();
    tokio::pin!(wait_fut);
    tokio::pin!(shutdown);

    let wait_res = tokio::select! {
        res = &mut wait_fut => res,
        _ = &mut shutdown => {
            tracing::info!("shutdown signal received; cancelling stdio MCP service");
            ct.cancel();
            match tokio::time::timeout(std::time::Duration::from_secs(5), &mut wait_fut).await {
                Ok(res) => res,
                Err(_) => {
                    tracing::warn!("timed out waiting for stdio MCP service shutdown");
                    Ok(rmcp::service::QuitReason::Cancelled)
                }
            }
        }
    };

    if disconnect_on_exit {
        for id in registry.account_ids() {
            registry.disconnect_existing_for_reload(&id);
        }
    }

    let _quit_reason = wait_res?;
    Ok(())
}

async fn stdio_shutdown_signal() {
    let ctrl_c = async {
        if let Err(err) = tokio::signal::ctrl_c().await {
            tracing::warn!(error = %err, "failed to install Ctrl+C shutdown handler");
            std::future::pending::<()>().await;
        }
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut stream) => {
                stream.recv().await;
            }
            Err(err) => {
                tracing::warn!(error = %err, "failed to install SIGTERM shutdown handler");
                std::future::pending::<()>().await;
            }
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::mock::MockBackend;
    use crate::config::Config;
    use crate::storage::Storage;
    use crate::types::{BackendStatus, CanonicalChatId};
    use serde_json::{Value, json};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    #[tokio::test]
    async fn serve_io_registry_routes_multi_account_calls() {
        let cfg = Config::from_toml_str(
            r#"
            default_account = "work"

            [accounts.work]
            label = "Work"

            [accounts.personal]
            label = "Personal"
            "#,
        )
        .unwrap();
        let storage = Arc::new(Storage::open_in_memory().unwrap());
        let registry = Arc::new(
            AccountRegistry::from_config_with_factory(cfg, storage, |id, _| {
                let backend = MockBackend::new();
                backend.set_status(BackendStatus {
                    connected: true,
                    user_id: Some(
                        CanonicalChatId::parse(if id.as_str() == "work" { "101" } else { "202" })
                            .unwrap(),
                    ),
                    username: Some(format!("{}_user", id.as_str())),
                    phone_masked: None,
                    dc_id: Some(2),
                });
                Ok(Arc::new(backend))
            })
            .unwrap(),
        );

        let (client_read, server_write) = tokio::io::duplex(256 * 1024);
        let (server_read, mut client_write) = tokio::io::duplex(256 * 1024);
        let handle =
            tokio::spawn(
                async move { serve_io_registry(registry, server_read, server_write).await },
            );

        let mut reader = BufReader::new(client_read);
        let init_line = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": { "name": "test-client", "version": "1.0" }
            }
        })
        .to_string();
        client_write
            .write_all(format!("{init_line}\n").as_bytes())
            .await
            .unwrap();
        client_write.flush().await.unwrap();

        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
        let init_resp: Value = serde_json::from_str(&line).unwrap();
        assert!(init_resp.get("error").is_none(), "init error: {init_resp}");

        let notif = json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        })
        .to_string();
        client_write
            .write_all(format!("{notif}\n").as_bytes())
            .await
            .unwrap();

        let call = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "status",
                "arguments": { "account": "personal" }
            }
        })
        .to_string();
        client_write
            .write_all(format!("{call}\n").as_bytes())
            .await
            .unwrap();
        client_write.flush().await.unwrap();

        line.clear();
        reader.read_line(&mut line).await.unwrap();
        let call_resp: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(
            call_resp["result"]["structuredContent"]["telegram"]["username"],
            "personal_user"
        );

        drop(client_write);
        drop(reader);
        let _ = handle.await;
    }

    #[tokio::test]
    async fn serve_io_registry_with_shutdown_cancels_service_and_disconnects_all_backends() {
        use std::sync::Mutex;

        let cfg = Config::from_toml_str(
            r#"
            default_account = "work"

            [accounts.work]
            label = "Work"

            [accounts.personal]
            label = "Personal"
            "#,
        )
        .unwrap();
        let storage = Arc::new(Storage::open_in_memory().unwrap());
        let backends = Arc::new(Mutex::new(Vec::<(String, Arc<MockBackend>)>::new()));
        let backends_factory = Arc::clone(&backends);
        let disconnected = Arc::new(Mutex::new(Vec::<String>::new()));
        let disc_backends = Arc::clone(&backends);
        let disc_hook = Arc::clone(&disconnected);
        let registry = Arc::new(
            AccountRegistry::from_config_with_factory(cfg, storage, move |id, _| {
                let backend = Arc::new(MockBackend::new());
                backend.set_status(BackendStatus {
                    connected: true,
                    user_id: Some(
                        CanonicalChatId::parse(if id.as_str() == "work" { "101" } else { "202" })
                            .unwrap(),
                    ),
                    username: Some(format!("{}_user", id.as_str())),
                    phone_masked: None,
                    dc_id: Some(2),
                });
                backends_factory
                    .lock()
                    .unwrap()
                    .push((id.as_str().to_string(), Arc::clone(&backend)));
                Ok(backend)
            })
            .unwrap()
            .with_disconnect_hook(move |backend: &MockBackend| {
                let list = disc_backends.lock().unwrap();
                if let Some(alias) = list
                    .iter()
                    .find_map(|(k, v)| std::ptr::eq(Arc::as_ptr(v), backend).then(|| k.clone()))
                {
                    disc_hook.lock().unwrap().push(alias);
                }
            }),
        );

        let (client_read, server_write) = tokio::io::duplex(256 * 1024);
        let (server_read, mut client_write) = tokio::io::duplex(256 * 1024);
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let reg_clone = Arc::clone(&registry);
        let handle = tokio::spawn(async move {
            serve_io_registry_with_shutdown(reg_clone, server_read, server_write, async move {
                let _ = rx.await;
            })
            .await
        });

        let mut reader = BufReader::new(client_read);
        let init_line = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": { "name": "test-client", "version": "1.0" }
            }
        })
        .to_string();
        client_write
            .write_all(format!("{init_line}\n").as_bytes())
            .await
            .unwrap();
        client_write.flush().await.unwrap();
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
        let init_resp: Value = serde_json::from_str(&line).unwrap();
        assert!(init_resp.get("error").is_none(), "init error: {init_resp}");

        // Keep streams open (no EOF) and trigger shutdown signal.
        let _ = tx.send(());
        let res = tokio::time::timeout(std::time::Duration::from_secs(3), handle)
            .await
            .expect("stdio server should cancel within timeout")
            .expect("stdio task should not panic");
        assert!(res.is_ok(), "stdio exited with error: {res:?}");

        let mut disc = disconnected.lock().unwrap().clone();
        disc.sort();
        assert_eq!(disc, vec!["personal", "work"]);
    }
}
