use std::time::Duration;

use url::Url;
use uuid::Uuid;
use warpgate_common::Protocol;
use warpgate_common::authzen::{
    AuthzenClient, AuthzenDecisionRequest, AuthzenResourceSearchRequest, AuthzenSubject,
    AuthzenTargetVocabulary, AuthzenTimeouts,
};

#[tokio::test]
async fn live_openfga_evaluates_ssh_connect_policy() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let required = [
        "AUTHZEN_ENDPOINT",
        "AUTHZEN_BEARER",
        "AUTHZEN_MODEL_ID",
        "AUTHZEN_TARGET_ID",
    ];
    let missing: Vec<_> = required
        .iter()
        .copied()
        .filter(|name| std::env::var(name).map_or(true, |value| value.is_empty()))
        .collect();
    if !missing.is_empty() {
        eprintln!(
            "skipping live AuthZEN OpenFGA integration test; missing environment variables: {}",
            missing.join(", ")
        );
        return;
    }

    let evaluation_endpoint = std::env::var("AUTHZEN_ENDPOINT")
        .expect("AUTHZEN_ENDPOINT was checked above")
        .parse::<Url>()
        .expect("AUTHZEN_ENDPOINT must be a valid URL");
    let mut search_endpoint = evaluation_endpoint.clone();
    let search_path = search_endpoint
        .path()
        .strip_suffix("/evaluation")
        .expect("AUTHZEN_ENDPOINT must end in /evaluation")
        .to_owned()
        + "/search/resource";
    search_endpoint.set_path(&search_path);
    let bearer = std::env::var("AUTHZEN_BEARER").expect("AUTHZEN_BEARER was checked above");
    let model_id = std::env::var("AUTHZEN_MODEL_ID").expect("AUTHZEN_MODEL_ID was checked above");
    let target_id = std::env::var("AUTHZEN_TARGET_ID")
        .expect("AUTHZEN_TARGET_ID was checked above")
        .parse::<Uuid>()
        .expect("AUTHZEN_TARGET_ID must be a UUID");
    let client = AuthzenClient::new(
        evaluation_endpoint,
        bearer,
        AuthzenTimeouts {
            request: Duration::from_secs(10),
            connect: Duration::from_secs(5),
        },
    )
    .expect("live AuthZEN client should be valid")
    .with_model_id_header("openfga-authorization-model-id", model_id)
    .expect("AUTHZEN_MODEL_ID must be a valid HTTP header value");

    let subject = |groups: &[&str]| AuthzenSubject {
        issuer: "warpgate-authzen-live-test".to_owned(),
        sub: "warpgate-authzen-live-test".to_owned(),
        groups: groups.iter().map(|group| (*group).to_owned()).collect(),
        extra_claims: Default::default(),
    };

    let decision = |groups: &[&str], target_id| {
        AuthzenDecisionRequest::target(subject(groups), target_id, Protocol::Ssh)
    };

    assert!(
        client
            .evaluate(&decision(&["ops"], target_id))
            .await
            .expect("ops evaluation should succeed"),
        "ops must be allowed for the configured target"
    );
    assert!(
        !client
            .evaluate(&decision(&["lecture"], target_id))
            .await
            .expect("lecture evaluation should succeed"),
        "lecture must be denied for the configured target"
    );
    assert!(
        !client
            .evaluate(&decision(&[], target_id))
            .await
            .expect("empty-groups evaluation should succeed"),
        "an empty group list must be denied for the configured target"
    );
    assert!(
        !client
            .evaluate(&decision(&["ops"], Uuid::new_v4()))
            .await
            .expect("other-target evaluation should succeed"),
        "ops must be denied for another target"
    );

    let search = |groups: &[&str]| AuthzenResourceSearchRequest {
        endpoint: search_endpoint.clone(),
        subject: subject(groups),
        vocabulary: AuthzenTargetVocabulary::new("connect", "ssh_target")
            .expect("search vocabulary should be valid"),
        page_limit: 100,
        max_pages: 10,
        max_results: 1_000,
    };

    assert_eq!(
        client
            .search_resources(&search(&["ops"]))
            .await
            .expect("ops resource search should succeed"),
        vec![target_id.to_string()],
        "ops must find exactly the configured target"
    );
    assert_eq!(
        client
            .search_resources(&search(&["lecture"]))
            .await
            .expect("lecture resource search should succeed"),
        Vec::<String>::new(),
        "lecture must not find any targets"
    );
}
