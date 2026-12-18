from app.models.models import Alert, DetectionRule, IncidentCase, SecurityLog, alert_log_association


def test_reset_deletes_operational_records_and_preserves_rules(client, db_session):
    rule = db_session.query(DetectionRule).first()
    assert rule is not None

    counts_before = {
        "logs": db_session.query(SecurityLog).count(),
        "alerts": db_session.query(Alert).count(),
        "cases": db_session.query(IncidentCase).count(),
    }

    log = SecurityLog(
        event_type="web",
        severity="ERROR",
        message="test event",
        raw_payload="test event",
    )
    case = IncidentCase(title="Test case", severity="HIGH", status="OPEN")
    db_session.add_all([log, case])
    db_session.flush()
    db_session.add(
        Alert(
            rule_id=rule.id,
            trigger_log_id=log.id,
            title="Test alert",
            description="Test alert description",
            severity="HIGH",
            status="NEW",
            case_id=case.id,
            related_logs=[log],
        )
    )
    db_session.commit()
    rules_before_reset = db_session.query(DetectionRule).count()

    response = client.delete("/api/v1/logs/reset")

    assert response.status_code == 200
    assert response.json() == {
        "status": "success",
        "deleted": {
            "logs": counts_before["logs"] + 1,
            "alerts": counts_before["alerts"] + 1,
            "cases": counts_before["cases"] + 1,
        },
        "preserved": {"detection_rules": rules_before_reset},
    }
    assert db_session.query(SecurityLog).count() == 0
    assert db_session.query(Alert).count() == 0
    assert db_session.query(IncidentCase).count() == 0
    assert db_session.query(alert_log_association).count() == 0
    assert db_session.query(DetectionRule).count() == rules_before_reset
