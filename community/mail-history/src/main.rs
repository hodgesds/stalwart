// SPDX-License-Identifier: AGPL-3.0-only
use stalwart_community_mail_history::{App, Config};
use std::time::Duration;

#[tokio::main(worker_threads = 2)]
async fn main() -> anyhow::Result<()> {
    let mut args = std::env::args_os().skip(1);
    let path = args
        .next()
        .ok_or_else(|| anyhow::anyhow!("usage: stalwart-community-mail-history CONFIG.json"))?;
    anyhow::ensure!(
        args.next().is_none(),
        "usage: stalwart-community-mail-history CONFIG.json"
    );
    let path = std::path::absolute(path)?;
    let bytes = stalwart_community_mail_history::private_fs::read_private(&path, 65536)?;
    let config: Config = serde_json::from_slice(&bytes)
        .map_err(|_| anyhow::anyhow!("invalid configuration JSON"))?;
    let listen = config.listen;
    let app = App::open(config).await?;
    let listener = tokio::net::TcpListener::bind(listen).await?;
    let maintenance = app.clone();
    let task = tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(60));
        loop {
            interval.tick().await;
            // Bounded work each minute. A backlog remains hidden from queries.
            if maintenance.maintain().await.is_err() {
                eprintln!("delivery history operational maintenance failed");
            }
        }
    });
    let notifier = app.clone();
    let notifications = tokio::spawn(async move {
        notifier.run_notifications().await;
    });
    eprintln!("community delivery history listening on {listen}");
    axum::serve(listener, app.router())
        .with_graceful_shutdown(shutdown())
        .await?;
    task.abort();
    notifications.abort();
    let _ = task.await;
    let _ = notifications.await;
    app.close().await;
    Ok(())
}

async fn shutdown() {
    #[cfg(unix)]
    {
        let mut terminate =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                .expect("install SIGTERM handler");
        tokio::select! { _ = tokio::signal::ctrl_c() => {}, _ = terminate.recv() => {} }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
