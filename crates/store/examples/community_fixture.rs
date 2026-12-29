// SPDX-License-Identifier: AGPL-3.0-only
//! Disposable native acceptance fixture. This example never opens an existing DB.
#[cfg(feature = "sqlite")]
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    use registry::schema::enums::{AcmeChallengeType, Permission};
    use registry::schema::{
        prelude::Object,
        structs::{AcmeProvider, Application, Authentication, DataStore, Role, SqliteStore},
    };
    use registry::types::{EnumImpl, map::Map};
    use std::{fs::OpenOptions, io::Write, path::PathBuf};
    use store::{
        RegistryStore,
        registry::write::{RegistryWrite, RegistryWriteResult},
    };

    let mut args = std::env::args_os().skip(1);
    let root = PathBuf::from(
        args.next()
            .ok_or("One disposable fixture directory is required")?,
    );
    let certificate_operations_fixture = match args.next() {
        Some(flag) if flag == "--certificate-operations-fixture" => true,
        None => false,
        _ => return Err("Unexpected fixture argument".into()),
    };
    if args.next().is_some() {
        return Err("Unexpected fixture argument".into());
    }
    let temporary = std::env::temp_dir().canonicalize()?;
    let root = root.canonicalize()?;
    if root.parent() != Some(temporary.as_path())
        || !root
            .file_name()
            .and_then(|v| v.to_str())
            .is_some_and(|v| v.starts_with("stalwart-native-acceptance-"))
        || std::fs::read_dir(&root)?.next().is_some()
    {
        return Err(
            "Fixture needs an empty direct temporary directory named stalwart-native-acceptance-*"
                .into(),
        );
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if root.metadata()?.permissions().mode() & 0o077 != 0 {
            return Err("Fixture directory must be private".into());
        }
    }
    let path = root.join("data.sqlite3");
    let config = root.join("config.json");
    let data = serde_json::to_vec(&DataStore::Sqlite(SqliteStore {
        path: path
            .to_str()
            .ok_or("Fixture path must be UTF-8")?
            .to_owned(),
        pool_workers: Some(2),
        pool_max_connections: Some(4),
    }))?;
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&config)?;
    file.write_all(&data)?;
    file.sync_all()?;
    store::write::compress::init();
    let registry = RegistryStore::init(config, false)
        .await
        .map_err(std::io::Error::other)?;
    // A disabled native Application prevents the default WebUI download. No
    // upstream UI is modified, downloaded or redistributed by this fixture.
    let app: Object = Application {
        description: "Disposable native acceptance; downloads disabled".into(),
        enable: false,
        resource_url: "https://example.invalid/disabled.zip".into(),
        url_prefix: Map::new(vec!["/native-fixture-disabled".into()]),
        ..Default::default()
    }
    .into();
    match registry
        .write(RegistryWrite::insert(&app))
        .await
        .map_err(|_| "Cannot seed disabled fixture application")?
    {
        RegistryWriteResult::Success(_) => (),
        other => {
            return Err(format!("Disabled fixture application was rejected: {other:?}").into());
        }
    }
    // Recovery mode intentionally skips normal default-role provisioning. Seed
    // one explicit disposable User role so this rehearsal can test real scoped
    // service credentials without granting it global administrator authority.
    let user_permissions = Permission::ALL
        .iter()
        .copied()
        .filter(|permission| {
            let name = permission.as_str();
            *permission == Permission::Authenticate
                || name.starts_with("jmap")
                || name.starts_with("sysApiKey")
        })
        .collect();
    let role: Object = Role {
        description: "Disposable native acceptance user role".into(),
        enabled_permissions: Map::new(user_permissions),
        ..Default::default()
    }
    .into();
    let role_id = match registry
        .write(RegistryWrite::insert(&role))
        .await
        .map_err(|_| "Cannot seed fixture role")?
    {
        RegistryWriteResult::Success(id) => id,
        _ => return Err("Fixture role was rejected".into()),
    };
    let authentication: Object = Authentication {
        default_user_role_ids: Map::new(vec![role_id]),
        ..Default::default()
    }
    .into();
    if !matches!(
        registry
            .write(RegistryWrite::insert(&authentication))
            .await
            .map_err(|_| "Cannot seed fixture role binding")?,
        RegistryWriteResult::Success(_)
    ) {
        return Err("Fixture role binding was rejected".into());
    }
    let mut report = serde_json::json!({"initialized": true, "recoveryAccountId": types::id::Id::from(u32::MAX).to_string()});
    if certificate_operations_fixture {
        // Test-only typed seeding avoids the provider API's outbound account
        // creation. Recovery-mode workers stay disabled; even accidental use
        // points only at a closed loopback port and has no account/key material.
        let provider: Object = AcmeProvider {
            description: "Synthetic certificate-operations fixture; never issue".into(),
            contact: Map::new(vec!["mailto:synthetic@native.test".into()]),
            directory: "https://127.0.0.1:9/disabled-acme-directory".into(),
            account_uri: "https://127.0.0.1:9/disabled-acme-account".into(),
            account_key: "synthetic-disabled-no-private-key".into(),
            challenge_type: AcmeChallengeType::Http01,
            ..Default::default()
        }
        .into();
        let id = match registry
            .write(RegistryWrite::insert(&provider))
            .await
            .map_err(|_| "Cannot seed synthetic fixture provider")?
        {
            RegistryWriteResult::Success(id) => id,
            other => {
                return Err(format!("Synthetic fixture provider was rejected: {other:?}").into());
            }
        };
        report["syntheticAcmeProviderId"] = serde_json::json!(id.to_string());
    }
    println!("{report}");
    Ok(())
}
#[cfg(not(feature = "sqlite"))]
fn main() {
    eprintln!("community_fixture requires the sqlite feature; no fixture created");
    std::process::exit(2);
}
