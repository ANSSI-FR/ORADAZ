//! An operator stop (SIGTERM / Ctrl+C menu → `Error::Cancelled`) must leave a
//! `.broken` archive that still carries `metadata.json` and `stats.json`.

#![cfg(unix)]

mod common;

use common::default_test_config;
use dashmap::DashMap;
use mla::crypto::mlakey::generate_mla_keypair_from_seed;
use oradaz::collect::auth::tokens::{Token, TokenState};
use oradaz::collect::dump::Dumper;
use oradaz::collect::{CollectionTimes, finalize_operator_stop};
use oradaz::inspect::loader::{ArchiveNeeds, LogNeed};
use oradaz::inspect::mla_reader::read_archive;
use oradaz::utils::client::OradazClient;
use oradaz::utils::config::AdditionalMlaKeys;
use oradaz::utils::errors::Error;
use oradaz::utils::writer::actor::spawn_writer_task;
use serde_json::json;
use std::fs;
use std::process::Command;
use std::sync::{Arc, atomic::AtomicBool};
use std::time::Duration;
use tempfile::TempDir;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

#[tokio::test]
async fn operator_stop_archive_has_metadata_and_stats() {
    let run_name = "22222222-2222-4222-8222-222222222222_20261126-120000";
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1.0/users"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"value": []}))
                .set_delay(Duration::from_secs(3)),
        )
        .mount(&server)
        .await;

    let dir = TempDir::new().unwrap();
    let schema_path = dir.path().join("schema.json");
    fs::write(
        &schema_path,
        json!({
            "oradaz_version": oradaz::VERSION, "schema_version": "test",
            "services": [{
                "name": "graph_mock", "scopes": [], "mandatory_auth": true,
                "url_scheme": format!("{}[URI]", server.uri()),
                "default_api_behavior": {},
                "apis": [{"name": "users", "uri": "/v1.0/users"}]
            }]
        })
        .to_string(),
    )
    .unwrap();

    let (private_key, public_key) = generate_mla_keypair_from_seed([9u8; 32]);
    let mut pub_buf = Vec::new();
    public_key.serialize_public_key(&mut pub_buf).unwrap();
    let mut priv_buf = Vec::new();
    private_key.serialize_private_key(&mut priv_buf).unwrap();
    let key_path = dir.path().join("test.mlapriv");
    fs::write(&key_path, &priv_buf).unwrap();

    let mut config = default_test_config();
    config.output_mla = Some(true);
    config.no_check = Some(true);
    config.schema_file = Some(schema_path.to_str().unwrap().to_string());
    config.additional_mla_keys = Some(AdditionalMlaKeys {
        key_files: None,
        keys: Some(vec![String::from_utf8(pub_buf).unwrap()]),
    });
    let (writer, _writer_task) = spawn_writer_task(
        config.clone(),
        dir.path().to_path_buf(),
        run_name.to_string(),
    )
    .await
    .unwrap();
    let tokens = Arc::new(DashMap::new());
    tokens.insert(
        Arc::from("graph_mock"),
        Arc::new(TokenState::new(Token {
            tenant_id: "test-tenant".to_string(),
            client_id: "test-client".to_string(),
            service: "graph_mock".to_string(),
            expires_on: chrono::Utc::now().timestamp() + 3600,
            access_token: "synthetic-test-token".to_string(),
            refresh_token: None,
            token_type: "Bearer".to_string(),
            user_id: "test-user".to_string(),
            user_principal_name: "test@example.com".to_string(),
            scopes: vec![],
        })),
    );
    let mut dumper = Dumper::new_with_tokens(
        "test-tenant",
        "test-client",
        &writer,
        &config,
        OradazClient::new(&config).unwrap(),
        tokens,
        0,
    )
    .await
    .unwrap();

    let program_start = chrono::Utc::now();
    let dump_start = chrono::Utc::now();
    // Fire SIGTERM once the request is in flight: the dump has installed its
    // handler by then, so the signal is a graceful stop, not a process kill.
    let in_flight = {
        let server = &server;
        async move {
            loop {
                if !server
                    .received_requests()
                    .await
                    .unwrap_or_default()
                    .is_empty()
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            // `kill` runs as the `sh` builtin: minimal images such as
            // debian-slim ship no `kill` executable, but always ship `sh`.
            let pid = std::process::id().to_string();
            assert!(
                Command::new("sh")
                    .args(["-c", "kill -TERM \"$1\"", "sh", &pid])
                    .status()
                    .unwrap()
                    .success()
            );
        }
    };
    let (result, ()) = tokio::time::timeout(Duration::from_secs(60), async {
        tokio::join!(dumper.dump(Arc::new(AtomicBool::new(false))), in_flight)
    })
    .await
    .expect("collection must terminate");
    assert!(matches!(result, Err(Error::Cancelled)), "got {result:?}");

    let times = CollectionTimes {
        program_start,
        collection_date: program_start,
        dump_start,
        dump_end: chrono::Utc::now(),
    };
    finalize_operator_stop(&dumper, run_name, &times).await;

    let broken = dir.path().join(format!("{run_name}.mla.broken"));
    assert!(
        broken.exists(),
        "operator stop must yield a .broken archive"
    );
    let contents = read_archive(
        broken.to_str().unwrap(),
        key_path.to_str().unwrap(),
        &ArchiveNeeds {
            errors: false,
            log: LogNeed::Never,
        },
        true,
    )
    .expect("the broken archive must be readable");
    let metadata = contents.metadata.expect("metadata.json must be present");
    assert_eq!(metadata["tenant"], "test-tenant");
    assert!(contents.stats.is_some(), "stats.json must be present");
}
