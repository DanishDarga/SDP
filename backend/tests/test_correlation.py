import re

from app.models.models import SecurityLog, Alert, DetectionRule
from app.services.rule_loader import refresh_rules
from app.services.correlation_engine import correlate_log

def test_signature_alert_generation(db_session):
    """
    Tests that a log containing a SQL Injection pattern triggers
    a database Alert immediately through signature matching.
    """
    # Initialize the rules cache registry
    refresh_rules(db_session)
    
    # Create the malicious log entry
    malicious_log = SecurityLog(
        event_type="web",
        severity="INFO",
        message="GET /index.php?id=1 UNION SELECT username, password FROM users--",
        raw_payload="GET /index.php?id=1 UNION SELECT username, password FROM users--",
        source_ip="203.0.113.45"
    )
    db_session.add(malicious_log)
    db_session.commit()
    db_session.refresh(malicious_log)
    
    # Run correlation engine
    correlate_log(malicious_log, db_session)
    
    # Check if Alert was generated
    alert = db_session.query(Alert).filter(Alert.trigger_log_id == malicious_log.id).first()
    assert alert is not None
    assert alert.rule_id == "RULE-WEB-SQLI"
    assert alert.severity == "CRITICAL"
    assert "SQL Injection" in alert.title
    assert alert.description == alert.rule.description
    assert "Pattern found" not in alert.description

def test_sqli_rule_ignores_quotes_but_matches_injection_syntax(db_session):
    refresh_rules(db_session)
    rule = next(rule for rule in refresh_rules(db_session) if rule.id == "RULE-WEB-SQLI")

    assert not re.search(rule.pattern, """{"body": "O'Connor's color"}""")
    assert not re.search(
        rule.pattern,
        """{"body": "In JavaScript, write console.log('hello') to test."}""",
    )
    assert re.search(rule.pattern, "GET /login?user=admin' OR '1'='1 HTTP/1.1")

def test_repeated_signature_logs_from_same_source_share_one_alert(db_session):
    refresh_rules(db_session)
    source_ip = "203.0.113.210"
    logs = []

    for port in (21, 22, 443):
        log = SecurityLog(
            event_type="firewall",
            severity="INFO",
            message=f"Nmap scan blocked on destination port {port}",
            raw_payload=f"scan source={source_ip} destination_port={port}",
            source_ip=source_ip,
            destination_port=port,
        )
        db_session.add(log)
        db_session.commit()
        db_session.refresh(log)
        logs.append(log)
        correlate_log(log, db_session)

    alerts = (
        db_session.query(Alert)
        .filter(Alert.rule_id == "RULE-NETWORK-SCAN")
        .join(Alert.trigger_log)
        .filter(SecurityLog.source_ip == source_ip)
        .all()
    )
    assert len(alerts) == 1
    assert alerts[0].trigger_log_id == logs[0].id
    assert {log.id for log in alerts[0].related_logs} == {
        log.id for log in logs
    }


def test_network_scan_detection_uses_scanner_metadata_not_generic_ping(db_session):
    rules = refresh_rules(db_session)
    scan_log = SecurityLog(
        event_type="firewall",
        severity="INFO",
        message="Firewall blocked a connection attempt",
        raw_payload="action=block src=203.0.113.15 dst=10.0.0.5 dport=443",
        source_ip="203.0.113.15",
        user_agent="Security Scanner (Nmap)",
    )
    ping_log = SecurityLog(
        event_type="system",
        severity="INFO",
        message="Scheduled ping health check completed",
        raw_payload="health_check=ping status=success",
    )
    db_session.add_all([scan_log, ping_log])
    db_session.commit()
    db_session.refresh(scan_log)
    db_session.refresh(ping_log)

    correlate_log(scan_log, db_session)
    correlate_log(ping_log, db_session)

    scan_alert = db_session.query(Alert).filter(Alert.trigger_log_id == scan_log.id).first()
    assert scan_alert is not None
    assert scan_alert.rule_id == "RULE-NETWORK-SCAN"
    assert scan_alert.description == next(rule for rule in rules if rule.id == "RULE-NETWORK-SCAN").description
    assert db_session.query(Alert).filter(Alert.trigger_log_id == ping_log.id).count() == 0


def test_signature_detection_checks_raw_payload(db_session):
    refresh_rules(db_session)
    log = SecurityLog(
        event_type="web",
        severity="INFO",
        message="Request received by login endpoint",
        raw_payload="GET /login?user=admin' OR '1'='1 HTTP/1.1",
        source_ip="203.0.113.25",
    )
    db_session.add(log)
    db_session.commit()
    db_session.refresh(log)

    correlate_log(log, db_session)

    alert = db_session.query(Alert).filter(Alert.trigger_log_id == log.id).first()
    assert alert is not None
    assert alert.rule_id == "RULE-WEB-SQLI"

def test_brute_force_rate_alert(db_session):
    """
    Tests that 5 failed login attempts from the same IP trigger
    a Brute Force Alert.
    """
    refresh_rules(db_session)
    
    ip_address = "185.199.108.153"
    
    # Generate 5 failed login logs
    for i in range(5):
        log = SecurityLog(
            event_type="auth",
            severity="WARNING",
            message="Failed password for invalid user admin",
            raw_payload="sshd: Failed password for admin",
            source_ip=ip_address
        )
        db_session.add(log)
        db_session.commit()
        db_session.refresh(log)
        
        # Correlate this log
        correlate_log(log, db_session)
        
    # Check if a brute-force alert was generated
    alerts = db_session.query(Alert).filter(Alert.rule_id == "RULE-AUTH-BRUTEFORCE").all()
    assert len(alerts) == 1
    
    alert = alerts[0]
    assert alert.severity == "HIGH"
    assert ip_address in alert.description
