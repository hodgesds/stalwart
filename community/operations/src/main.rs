// SPDX-License-Identifier: AGPL-3.0-only
use serde_json::{Value, json};
use stalwart_community_operations::{
    OperationError as E, Result, backup, certificates, client::NativeClient, config::Config,
    fsutil, monitor, secondary,
};
use std::{collections::BTreeMap, path::PathBuf};

struct Arguments {
    command: String,
    config: PathBuf,
    options: BTreeMap<String, String>,
}
fn arguments() -> Result<Arguments> {
    let mut args = std::env::args().skip(1);
    let command = args.next().ok_or(E::Invalid)?;
    let allowed: &[&str] = match command.as_str() {
        "restore" | "secondary-restore" => &["--config", "--snapshot", "--target"],
        "secondary-copy" => &["--config", "--snapshot"],
        "renew-certificate" => &["--config", "--domain"],
        "sequence-floor" => &["--config", "--value"],
        "secondary-init" | "secondary-check" | "secondary-discard" | "plan" | "backup-init"
        | "backup" | "backup-check" | "resume-services" | "discard-capture" | "monitor"
        | "certificates" => &["--config"],
        _ => return Err(E::Invalid),
    };
    let mut options = BTreeMap::new();
    while let Some(key) = args.next() {
        if !allowed.contains(&key.as_str()) {
            return Err(E::Invalid);
        }
        let value = args.next().ok_or(E::Invalid)?;
        if options.insert(key, value).is_some() {
            return Err(E::Invalid);
        }
    }
    if options.len() != allowed.len() {
        return Err(E::Invalid);
    }
    let config = PathBuf::from(options.remove("--config").ok_or(E::Invalid)?);
    Ok(Arguments {
        command,
        config,
        options,
    })
}
async fn run() -> Result<Value> {
    let args = arguments()?;
    let c = match args.command.as_str() {
        "secondary-init" | "secondary-check" | "secondary-restore" => {
            Config::load_secondary(&args.config)?
        }
        "resume-services" | "secondary-discard" => Config::load_recovery(&args.config)?,
        "monitor" | "certificates" | "renew-certificate" | "sequence-floor" => {
            Config::load_monitor(&args.config)?
        }
        _ => Config::load(&args.config)?,
    };
    let _lock = fsutil::lock(&c.state_directory)?;
    let option = |key: &str| args.options.get(key).map(String::as_str).ok_or(E::Invalid);
    match args.command.as_str() {
        "plan" => Ok(
            json!({"version":1,"instance":c.instance,"backup_configured":c.backup.is_some(),"publisher_configured":c.publisher.is_some(),"expected_checks":c.expected_checks().into_iter().map(|(id,kind)|json!({"id":id,"kind":kind})).collect::<Vec<_>>()}),
        ),
        "monitor" => monitor::run(&c).await,
        "sequence-floor" => {
            monitor::sequence_floor(&c, option("--value")?.parse().map_err(|_| E::Invalid)?)
        }
        "certificates" => serde_json::to_value(
            certificates::inventory(
                &NativeClient::new(c.native.as_ref().ok_or(E::Invalid)?, false)?,
                &c.certificates,
                stalwart_community_operations::now()?,
            )
            .await?,
        )
        .map_err(|_| E::Unavailable),
        "renew-certificate" => serde_json::to_value(
            certificates::request_renewal(
                &NativeClient::new(c.native.as_ref().ok_or(E::Invalid)?, true)?,
                &c.certificates,
                option("--domain")?,
                stalwart_community_operations::now()?,
            )
            .await?,
        )
        .map_err(|_| E::Unavailable),
        command => {
            let b = c.backup.as_ref().ok_or(E::Invalid)?;
            let state = &c.state_directory;
            let instance = &c.instance;
            match command {
                "secondary-init" => secondary::initialize(b, state).await,
                "secondary-copy" => {
                    secondary::copy(b, state, instance, option("--snapshot")?).await
                }
                "secondary-check" => secondary::check(b, state, instance).await,
                "secondary-discard" => secondary::discard(b, state, instance),
                "secondary-restore" => {
                    secondary::restore(
                        b,
                        state,
                        instance,
                        option("--snapshot")?,
                        &PathBuf::from(option("--target")?),
                    )
                    .await
                }
                "backup-init" => backup::initialize(b, state).await,
                "backup" => serde_json::to_value(backup::backup(b, state, instance).await?)
                    .map_err(|_| E::Unavailable),
                "backup-check" => backup::check(b, state, instance).await,
                "resume-services" => backup::resume_services(b, state, instance).await,
                "discard-capture" => backup::discard_capture(b, state, instance),
                "restore" => {
                    backup::restore(
                        b,
                        state,
                        instance,
                        option("--snapshot")?,
                        &PathBuf::from(option("--target")?),
                    )
                    .await
                }
                _ => Err(E::Invalid),
            }
        }
    }
}
#[tokio::main(worker_threads = 2)]
async fn main() {
    // All captures and state files remain private, including SQLite/restic temps.
    #[cfg(unix)]
    unsafe {
        libc::umask(0o077);
    }
    match run().await {
        Ok(value) => println!("{value}"),
        Err(error) => {
            eprintln!("{}", json!({"error":error.to_string()}));
            std::process::exit(1);
        }
    }
}
