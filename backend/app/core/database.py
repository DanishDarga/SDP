from pathlib import Path
from typing import Generator

from sqlalchemy import create_engine
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import settings
from app.core.logging import logger
from app.models.models import Base


LEGACY_SQLI_PATTERN = r"""(?i)(UNION\s+SELECT|SELECT\s+.*\s+FROM|OR\s+\d+=\d+|['\"#]|/\*|\*/)"""
LEGACY_NETWORK_SCAN_PATTERN = r"(?i)(nmap|masscan|zgrab|scan|ping)"


database_url = make_url(settings.DATABASE_URL)
if database_url.get_backend_name() == "sqlite":
    sqlite_path = database_url.database
    if sqlite_path and sqlite_path != ":memory:" and not Path(sqlite_path).is_absolute():
        backend_dir = Path(__file__).resolve().parents[2]
        database_url = database_url.set(
            database=str((backend_dir / sqlite_path).resolve())
        )

connect_args = {"check_same_thread": False} if database_url.get_backend_name() == "sqlite" else {}
engine = create_engine(database_url, connect_args=connect_args, pool_pre_ping=True)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


def get_db() -> Generator[Session, None, None]:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def init_db() -> None:
    Base.metadata.create_all(bind=engine)

    from app.models.models import DetectionRule

    default_rules = [
        DetectionRule(
            id="RULE-AUTH-BRUTEFORCE",
            name="Failed Login Brute Force",
            description="Detects multiple failed login attempts from one source IP.",
            pattern=r"(?i)(Failed password|invalid user|authentication failure|Login failed|Failed login)",
            severity="HIGH",
            is_active=True,
        ),
        DetectionRule(
            id="RULE-WEB-SQLI",
            name="SQL Injection Attack",
            description="Identifies common SQL injection syntax in request data.",
            pattern=r"""(?i)(\bUNION\s+(?:ALL\s+)?SELECT\b|\bSELECT\b[^;\n]{1,100}\bFROM\s+[A-Za-z_][A-Za-z0-9_]*|\bOR\s+['"]?\d+['"]?\s*=\s*['"]?\d+|/\*|\*/)""",
            severity="CRITICAL",
            is_active=True,
        ),
        DetectionRule(
            id="RULE-WEB-XSS",
            name="Cross-Site Scripting (XSS)",
            description="Detects common script and HTML injection patterns.",
            pattern=r"(?i)(<script.*?>|javascript:|onload=|<img\s+src=.*onerror=)",
            severity="HIGH",
            is_active=True,
        ),
        DetectionRule(
            id="RULE-NETWORK-SCAN",
            name="Nmap / Network Port Scanning",
            description="Detects recognized network-scanning tools or explicit port-scan events. Verify whether the source is authorized.",
            pattern=r"(?i)(\bnmap\b|\bmasscan\b|\bzgrab\b|\b(?:port|network)\s+scan(?:ning)?\b)",
            severity="MEDIUM",
            is_active=True,
        ),
        DetectionRule(
            id="RULE-MALWARE-DETECTION",
            name="Malware / Trojan Activity Detected",
            description="Detects common malware and backdoor signatures.",
            pattern=r"(?i)(malware|trojan|ransomware|virus|backdoor|reverse shell|cnc contact)",
            severity="CRITICAL",
            is_active=True,
        ),
        DetectionRule(
            id="RULE-POLICY-VIOLATION",
            name="Security Policy Violation",
            description="Detects actions that appear to violate security policy.",
            pattern=r"(?i)(unauthorized access|policy violation|security policy bypass|privilege escalation)",
            severity="HIGH",
            is_active=True,
        ),
    ]

    with SessionLocal() as db:
        for rule in default_rules:
            existing_rule = db.get(DetectionRule, rule.id)
            if existing_rule is None:
                db.add(rule)
            elif rule.id == "RULE-WEB-SQLI" and existing_rule.pattern == LEGACY_SQLI_PATTERN:
                existing_rule.pattern = rule.pattern
                existing_rule.description = rule.description
            elif rule.id == "RULE-NETWORK-SCAN" and existing_rule.pattern == LEGACY_NETWORK_SCAN_PATTERN:
                existing_rule.pattern = rule.pattern
                existing_rule.description = rule.description
        db.commit()

        from app.services.rule_loader import refresh_rules

        refresh_rules(db)

    if database_url.get_backend_name() == "sqlite":
        _migrate_sqlite_schema()


def _migrate_sqlite_schema() -> None:
    from sqlalchemy import inspect, text

    inspector = inspect(engine)
    if "security_logs" not in inspector.get_table_names():
        return

    columns = {column["name"] for column in inspector.get_columns("security_logs")}
    with engine.begin() as connection:
        if "geo_latitude" not in columns:
            connection.execute(text("ALTER TABLE security_logs ADD COLUMN geo_latitude FLOAT"))
        if "geo_longitude" not in columns:
            connection.execute(text("ALTER TABLE security_logs ADD COLUMN geo_longitude FLOAT"))
