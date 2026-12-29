// SPDX-License-Identifier: AGPL-3.0-only
use stalwart_community_delivery_feedback::{Bridge, Config, Error, Result};
#[tokio::main]
async fn main() {
    if run().await.is_err() {
        eprintln!(
            "delivery-feedback command failed; review private configuration/state and fixed endpoint permissions"
        );
        std::process::exit(1);
    }
}
async fn run() -> Result<()> {
    let args: Vec<_> = std::env::args_os().collect();
    if args.len() != 3 {
        return Err(Error::Invalid);
    }
    let command = args[1].to_str().ok_or(Error::Invalid)?;
    if !matches!(command, "status" | "publish-once" | "serve") {
        return Err(Error::Invalid);
    }
    let config = Config::from_file(std::path::Path::new(&args[2]))?;
    let bridge = Bridge::open(config).await?;
    match command {
        "status" => println!("{}", bridge.status().await?),
        "publish-once" => println!(
            "{}",
            serde_json::json!({"processed":bridge.process_one().await?})
        ),
        "serve" => {
            let listener = tokio::net::TcpListener::bind(bridge.listen())
                .await
                .map_err(|_| Error::Unavailable)?;
            let (stop, shutdown) = tokio::sync::watch::channel(false);
            let worker = tokio::spawn(bridge.clone().worker(shutdown));
            let served = axum::serve(
                listener,
                stalwart_community_delivery_feedback::router(bridge.clone()),
            )
            .with_graceful_shutdown(async move {
                shutdown_signal().await;
                let _ = stop.send(true);
            })
            .await;
            let _ = worker.await;
            served.map_err(|_| Error::Unavailable)?;
        }
        _ => return Err(Error::Invalid),
    }
    bridge.close().await;
    Ok(())
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        if let Ok(mut terminate) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            tokio::select! { _=tokio::signal::ctrl_c()=>{}, _=terminate.recv()=>{} }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}
