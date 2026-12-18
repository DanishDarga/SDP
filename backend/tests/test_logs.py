def test_bulk_log_ingestion(client):
    """
    Tests that posting a batch of security logs to the ingest endpoint
    successfully saves them and returns the populated DB entities.
    """
    payload = {
        "logs": [
            {
                "event_type": "auth",
                "severity": "WARNING",
                "message": "SSH Login Failed",
                "raw_payload": "sshd: login failed for admin from 192.168.1.100",
                "source_ip": "192.168.1.100",
                "destination_port": 22
            },
            {
                "event_type": "web",
                "severity": "CRITICAL",
                "message": "SQL Injection attempt detected",
                "raw_payload": "GET /index.php?id=1' UNION SELECT NULL--",
                "source_ip": "203.0.113.45",
                "destination_port": 443
            }
        ]
    }
    
    response = client.post("/api/v1/logs/ingest", json=payload)
    assert response.status_code == 201
    
    data = response.json()
    assert data["status"] == "success"
    assert data["count"] == 2
    logs_list = data["logs"]
    assert len(logs_list) == 2
    assert logs_list[0]["id"] is not None
    assert logs_list[0]["event_type"] == "auth"
    assert logs_list[0]["source_ip"] == "192.168.1.100"
    
    assert logs_list[1]["id"] is not None
    assert logs_list[1]["event_type"] == "web"
    assert logs_list[1]["source_ip"] == "203.0.113.45"

def test_ingestion_preserves_xss_evidence_and_links_detection(client):
    payload = {
        "logs": [
            {
                "event_type": "web",
                "severity": "WARNING",
                "message": "<script>alert('XSS')</script>Malicious Payload",
                "raw_payload": "<img src=x onerror=alert(1)>"
            }
        ]
    }
    
    response = client.post("/api/v1/logs/ingest", json=payload)
    assert response.status_code == 201
    
    data = response.json()
    assert data["status"] == "success"
    logs_list = data["logs"]
    assert logs_list[0]["message"] == "<script>alert('XSS')</script>Malicious Payload"
    assert logs_list[0]["raw_payload"] == "<img src=x onerror=alert(1)>"

    logs_response = client.get("/api/v1/logs?search=Malicious&event_type=web")
    assert logs_response.status_code == 200
    page = logs_response.json()
    assert page["total"] == 1
    assert len(page["items"]) == 1
    assert page["items"][0]["raw_payload"] == "<img src=x onerror=alert(1)>"
    assert page["items"][0]["alerts"][0]["rule_id"] == "RULE-WEB-XSS"
    assert "script and HTML" in page["items"][0]["alerts"][0]["description"]

    empty_page = client.get("/api/v1/logs?event_type=web&limit=1&offset=1").json()
    assert empty_page["items"] == []
    assert empty_page["total"] == 1

def test_map_uses_openstreetmap_tiles(client):
    response = client.get("/api/v1/logs/map")

    assert response.status_code == 200
    assert "https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png" in response.text
    assert "https://{s}.basemaps.cartocdn.com/" not in response.text
