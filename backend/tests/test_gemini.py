import pytest
from app.services import gemini_service
from app.services.gemini_service import generate_security_playbook, get_fallback_playbook


@pytest.fixture
def disable_external_ai(monkeypatch):
    monkeypatch.setattr(gemini_service, "GEMINI_ACTIVE", False)
    monkeypatch.setattr(gemini_service, "OPENROUTER_ACTIVE", False)
    monkeypatch.setattr(gemini_service, "MISTRAL_ACTIVE", False)

@pytest.mark.asyncio
async def test_fallback_brute_force(disable_external_ai):
    """
    Validates that the fallback playbook correctly identifies Brute Force attacks.
    """
    playbook = await generate_security_playbook(
        title="Failed Login Brute Force",
        description="Multiple failed logins from single IP",
        severity="HIGH",
        log_message="sshd[28451]: Failed password for admin",
        rule_pattern="Failed password",
        source_ip="198.51.100.45"
    )
    
    assert playbook["threat_level"] == "HIGH"
    assert "brute force" in playbook["analysis_summary"].lower()
    assert len(playbook["remediation_steps"]) > 0
    assert "198.51.100.45" in playbook["suggested_firewall_rule"]

@pytest.mark.asyncio
async def test_fallback_sql_injection(disable_external_ai):
    """
    Validates that the fallback playbook structures correct parameters for SQL injection attempts.
    """
    playbook = await generate_security_playbook(
        title="SQL Injection Attack Detected",
        description="SQL tokens in web request",
        severity="CRITICAL",
        log_message="GET /login.php?user=admin' OR '1'='1",
        rule_pattern="UNION SELECT",
        source_ip="203.0.113.82"
    )
    
    assert playbook["threat_level"] == "CRITICAL"
    assert "sql injection" in playbook["analysis_summary"].lower()
    assert "203.0.113.82" in playbook["suggested_firewall_rule"]

def test_fallback_generic():
    """
    Tests direct output of the fallback helper functions for other rule matches.
    """
    playbook = get_fallback_playbook(
        title="Suspicious Network Scanner Activity",
        severity="MEDIUM",
        log_message="Nmap ping scan detected"
    )
    
    assert playbook["threat_level"] == "MEDIUM"
    assert "scanner" in playbook["analysis_summary"].lower()


@pytest.mark.asyncio
async def test_gemini_request_uses_configured_api_key_and_model(monkeypatch):
    captured = {}

    class FakeResponse:
        is_error = False

        def json(self):
            return {
                "candidates": [
                    {"content": {"parts": [{"text": "Gemini response"}]}}
                ]
            }

    class FakeClient:
        def __init__(self, timeout):
            captured["timeout"] = timeout

        async def __aenter__(self):
            return self

        async def __aexit__(self, exc_type, exc_value, traceback):
            return None

        async def post(self, url, json, headers):
            captured.update(url=url, payload=json, headers=headers)
            return FakeResponse()

    monkeypatch.setattr(gemini_service.httpx, "AsyncClient", FakeClient)
    monkeypatch.setattr(gemini_service.settings, "GEMINI_API_KEY", "test-key")
    monkeypatch.setattr(gemini_service.settings, "GEMINI_MODEL_NAME", "test-model")

    response = await gemini_service._call_gemini(
        "Analyze this event", "You are a SOC analyst"
    )

    assert response == "Gemini response"
    assert "test-model:generateContent" in captured["url"]
    assert captured["headers"]["x-goog-api-key"] == "test-key"
    assert captured["payload"]["contents"][0]["parts"][0]["text"] == "Analyze this event"


@pytest.mark.asyncio
async def test_gemini_playbook_parses_structured_response(monkeypatch):
    monkeypatch.setattr(gemini_service, "GEMINI_ACTIVE", True)

    async def fake_call_gemini(*args, **kwargs):
        return (
            '{"threat_level":"HIGH","analysis_summary":"Suspicious login",'
            '"remediation_steps":["Review the source"],'
            '"suggested_firewall_rule":"deny <SOURCE_IP>"}'
        )

    monkeypatch.setattr(gemini_service, "_call_gemini", fake_call_gemini)
    playbook = await generate_security_playbook(
        title="Failed login",
        description="Repeated failures",
        severity="HIGH",
        log_message="Failed password",
        rule_pattern="Failed password",
        source_ip="203.0.113.8",
    )

    assert playbook["threat_level"] == "HIGH"
    assert playbook["suggested_firewall_rule"] == "deny 203.0.113.8"
