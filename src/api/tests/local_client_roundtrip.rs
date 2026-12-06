//! CLI delegation against a live API server that holds the metadata DB lock.

use std::time::Duration;

use crate::api::local_client::{DaemonClient, DaemonClientError, TransferOutcome};

use super::uploads_downloads::make_test_api_with_controller;

async fn serve(app: axum::Router) -> u16 {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    port
}

#[tokio::test]
async fn cli_delegation_works_while_daemon_holds_metadata_lock() {
    let (temp, state, token, app, workers) = make_test_api_with_controller(false).await;
    let db_path = temp.path().join("metadata.redb");

    // The "daemon" owns the redb lock: a second open must fail the way the CLI used to.
    let lock_err = crate::metadata::MetadataDb::open(&db_path, &state.config.active().metadata)
        .err()
        .expect("second open must fail while the daemon holds the lock");
    assert!(
        lock_err
            .to_string()
            .contains("Database already open. Cannot acquire lock."),
        "{lock_err}"
    );

    let port = serve(app).await;
    let client = DaemonClient::new(port, token.as_str());
    client.ping().await.unwrap();

    // put: relative paths are made absolute CLI-side; the daemon accepts and the CLI
    // follows the transfer. The test controller has no live network, so it fails
    // after the daemon registers the upload.
    let src = temp.path().join("source.bin");
    std::fs::write(&src, vec![7u8; 4096]).unwrap();
    let outcome = client
        .put_file(
            &src,
            Duration::from_secs(20),
            Duration::from_millis(50),
            |_| {},
        )
        .await
        .unwrap();
    match outcome {
        TransferOutcome::Failed { .. }
        | TransferOutcome::Paused { .. }
        | TransferOutcome::Completed { .. } => {}
        other => panic!("upload was not observed end-to-end: {other:?}"),
    }

    // get: API-level error for an unknown file reaches the user verbatim.
    let missing = uuid::Uuid::new_v4();
    let out = temp.path().join("restored").join("out.bin");
    let err = client
        .get_file(
            missing,
            &out,
            false,
            Duration::from_secs(1),
            Duration::from_millis(50),
            |_| {},
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, DaemonClientError::Api { status: 404, .. }),
        "{err}"
    );

    // repair / delete surface the API error instead of touching the DB themselves.
    assert!(matches!(
        client.repair(missing).await.unwrap_err(),
        DaemonClientError::Api { .. }
    ));
    assert!(matches!(
        client.delete_file(missing).await.unwrap_err(),
        DaemonClientError::Api { .. }
    ));

    // A wrong token is rejected with the API's auth error, not a protocol failure.
    let bad = DaemonClient::new(port, "wrong-token");
    assert!(matches!(
        bad.ping().await.unwrap_err(),
        DaemonClientError::Api { status: 401, .. }
    ));

    // The lock was never released or contended by the client calls.
    assert!(crate::metadata::MetadataDb::open(&db_path, &state.config.active().metadata).is_err());
    workers.drain(Duration::from_secs(10)).await.unwrap();
}
