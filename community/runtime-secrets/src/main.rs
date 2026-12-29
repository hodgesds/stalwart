// SPDX-License-Identifier: AGPL-3.0-only
use stalwart_community_runtime_secrets::Secrets;
use std::path::Path;

#[tokio::main]
async fn main() {
    if let Err(error) = run().await {
        eprintln!("runtime_secrets:{error}");
        std::process::exit(1);
    }
}
async fn run() -> stalwart_community_operations::Result<()> {
    use stalwart_community_operations::OperationError as E;
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args.len() < 3 || args[1] != "--config" {
        return Err(E::Invalid);
    }
    let secrets = Secrets::load(Path::new(&args[2]))?;
    let value = match args[0].as_str() {
        "plan" if args.len() == 3 => secrets.plan(),
        "deliver" if args.len() == 5 && args[3] == "--target" => {
            serde_json::to_value(secrets.deliver(Path::new(&args[4])).await?)
                .map_err(|_| E::Invalid)?
        }
        "enroll" if args.len() == 7 && args[3] == "--input" && args[5] == "--cas" => {
            secrets
                .enroll(
                    Path::new(&args[4]),
                    args[6].parse().map_err(|_| E::Invalid)?,
                )
                .await?
        }
        _ => return Err(E::Invalid),
    };
    println!(
        "{}",
        serde_json::to_string(&value).map_err(|_| E::Unavailable)?
    );
    Ok(())
}
