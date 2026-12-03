//! #117: per-topic diagnostics must survive the result mapper and CRD admission.
use kafka_backup_core::validation::{CheckOutcome, ValidationResult};
use kafka_backup_operator::crd::{
    CheckResultStatus, KafkaBackupValidation, KafkaBackupValidationStatus,
};
use kafka_backup_operator::reconcilers::validation::validation_check_status;
use kube::CustomResourceExt;
use serde_json::json;

fn result() -> ValidationResult {
    ValidationResult {
        check_name: "MessageCountCheck".into(),
        outcome: CheckOutcome::Failed,
        detail: "2 topics; 200 messages expected, 195 restored; 1 discrepancies".into(),
        data: json!({"counts_complete": true, "count_method": "read_committed_record_scan",
        "topic_counts": [
            {"topic": "orders", "expected": 100, "observed": 95, "delta": -5,
             "delta_percentage": -5.0, "outcome": "FAILED", "scan_complete": true,
             "partitions": [{"partition": 0, "expected": 100, "observed": 95,
                "target_start_offset": 0, "target_end_offset": 100}]},
            {"topic": "control", "expected": 100, "observed": 100, "delta": 0,
             "delta_percentage": 0.0, "outcome": "PASSED", "scan_complete": true,
             "partitions": []}
        ]}),
        duration_ms: 200,
    }
}

#[test]
fn status_keeps_all_topic_results_and_readable_failure_details() {
    let core = result();
    let status = serde_json::to_value(validation_check_status(&core)).unwrap();
    assert_eq!(
        status["data"], core.data,
        "structured details must not be discarded"
    );
    let message = status["message"].as_str().unwrap();
    assert!(message.contains("orders [FAILED]"));
    assert!(message.contains("Observed: 95"));
    assert!(message.contains("control [PASSED]"));
    let roundtrip: CheckResultStatus = serde_json::from_value(status.clone()).unwrap();
    assert_eq!(serde_json::to_value(roundtrip).unwrap(), status);
    if let Ok(path) = std::env::var("ISSUE117_STATUS_PATCH") {
        std::fs::write(
            path,
            serde_json::to_vec(&json!({"status": {"checkResults": [status]}})).unwrap(),
        )
        .unwrap();
    }
}

#[test]
fn crd_keeps_nested_diagnostics_in_both_distributed_bundles() {
    let crd = serde_json::to_value(KafkaBackupValidation::crd()).unwrap();
    let item = &crd["spec"]["versions"][0]["schema"]["openAPIV3Schema"]["properties"]["status"]
        ["properties"]["checkResults"]["items"];
    assert_eq!(item["properties"]["data"]["type"], "object");
    assert_eq!(
        item["properties"]["data"]["x-kubernetes-preserve-unknown-fields"],
        true
    );
    for bundle in [
        "deploy/crds/all.yaml",
        "deploy/helm/kafka-backup-operator/crds/all.yaml",
    ] {
        let text = std::fs::read_to_string(bundle).unwrap();
        assert!(
            text.contains("x-kubernetes-preserve-unknown-fields: true"),
            "{bundle} would prune diagnostic rows"
        );
    }
}

#[test]
fn incomplete_scan_remains_unknown_and_legacy_status_remains_readable() {
    let mut core = result();
    core.data["counts_complete"] = json!(false);
    core.data["topic_counts"][0]["observed"] = json!(null);
    core.data["topic_counts"][0]["delta"] = json!(null);
    core.data["topic_counts"][0]["delta_percentage"] = json!(null);
    let status = serde_json::to_value(validation_check_status(&core)).unwrap();
    assert_eq!(status["data"]["counts_complete"], false);
    assert!(status["data"]["topic_counts"][0]["observed"].is_null());
    let legacy: CheckResultStatus =
        serde_json::from_value(json!({"checkName": "MessageCountCheck", "outcome": "Passed"}))
            .unwrap();
    assert_eq!(legacy.outcome, "Passed");
}

#[test]
fn compacted_state_and_policy_assumptions_survive_warning_status() {
    let mut core = result();
    core.outcome = CheckOutcome::Warning;
    core.detail = "Compacted topic state is inconclusive".into();
    core.data["topic_counts"] = json!([{
        "topic": "orders",
        "outcome": "WARNING",
        "validation_method": "latest_key_value_state",
        "cleanup_policy": {
            "archive": {"effective": "compact", "assumed": false},
            "target": {"observed": null, "effective": "delete", "assumed": true}
        },
        "partitions": [{
            "partition": 0, "archive_live_keys": 12, "target_live_keys": 11,
            "validation_method": "latest_key_value_state",
            "missing_target_keys": 1, "inconclusive_reasons": ["cleanup policies differ"]
        }]
    }]);
    let status = validation_check_status(&core);
    assert_eq!(status.outcome, "Warning");
    assert_eq!(status.data.as_ref(), Some(&core.data));
    let message = status.message.unwrap();
    assert!(message.contains("Compacted topic state is inconclusive"));
    assert!(message.contains("latest_key_value_state"));
    assert!(message.contains("unknown; assuming delete"));
    assert!(message.contains("Live keys: archive 12 | target 11"));
    assert!(message.contains("Inconclusive: cleanup policies differ"));
}

#[test]
fn advisory_offset_results_and_core_errors_are_not_discarded() {
    let mut core = result();
    core.check_name = "OffsetRangeCheck".into();
    core.outcome = CheckOutcome::Skipped;
    core.data = json!({
        "advisory_bounds": [{
            "topic": "orders", "partition": 0,
            "archive_low": 1613616, "archive_high": 2317340,
            "earliest": 0, "latest": 140745,
            "reason": "compacted topic: physical offsets do not establish logical state equality"
        }]
    });
    let status = validation_check_status(&core);
    assert_eq!(status.outcome, "Skipped");
    assert_eq!(status.data.as_ref(), Some(&core.data));
    core.outcome = CheckOutcome::Failed;
    core.data = json!({"error": "cannot query partition bounds"});
    assert_eq!(validation_check_status(&core).data, Some(core.data));
}

#[test]
fn skipped_check_totals_survive_status_and_crd_admission() {
    let status: KafkaBackupValidationStatus = serde_json::from_value(json!({
        "phase": "Completed", "checksTotal": 2, "checksCompleted": 2,
        "checksPassed": 1, "checksFailed": 0, "checksWarned": 0, "checksSkipped": 1,
    }))
    .unwrap();
    assert_eq!(status.checks_skipped, Some(1));
    assert_eq!(serde_json::to_value(status).unwrap()["checksSkipped"], 1);
    let crd = serde_json::to_value(KafkaBackupValidation::crd()).unwrap();
    let schema = &crd["spec"]["versions"][0]["schema"]["openAPIV3Schema"]["properties"]["status"]
        ["properties"]["checksSkipped"];
    assert_eq!(schema["type"], "integer");
    for bundle in [
        "deploy/crds/all.yaml",
        "deploy/helm/kafka-backup-operator/crds/all.yaml",
    ] {
        assert!(std::fs::read_to_string(bundle)
            .unwrap()
            .contains("checksSkipped:"));
    }
}
