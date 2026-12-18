from pathlib import Path
from types import SimpleNamespace

from app.services import parser_service
from app.services.parser_service import parse_user_agent, resolve_geoip, resolve_geoip_location


def test_geoip_for_local_or_missing_addresses():
    assert resolve_geoip("192.168.1.1") == "Local Network"
    assert resolve_geoip("127.0.0.1") == "Localhost"
    assert resolve_geoip(None) == "Unknown"
    assert resolve_geoip("not-an-ip") == "Unknown"


def test_public_ip_is_unknown_without_geoip_database(monkeypatch, tmp_path):
    missing_database = tmp_path / "missing.mmdb"
    monkeypatch.setattr(
        parser_service, "_geoip_database_path", lambda: Path(missing_database)
    )
    assert resolve_geoip("8.8.8.8") == "Unknown"


def test_geoip_returns_country_and_coordinates(monkeypatch, tmp_path):
    class FakeReader:
        def city(self, ip):
            assert ip == "8.8.8.8"
            return SimpleNamespace(
                country=SimpleNamespace(name="United States"),
                registered_country=SimpleNamespace(name=None),
                location=SimpleNamespace(latitude=37.4, longitude=-122.1),
            )

    monkeypatch.setattr(parser_service, "_open_geoip_database", lambda path: FakeReader())
    fake_database = tmp_path / "fake.mmdb"
    fake_database.touch()
    monkeypatch.setattr(
        parser_service,
        "_geoip_database_path",
        lambda: Path(fake_database),
    )
    assert resolve_geoip_location("8.8.8.8") == (
        "United States",
        37.4,
        -122.1,
    )


def test_parse_user_agent():
    chrome_ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/123.0.0.0 Safari/537.36"
    firefox_ua = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:124.0) Gecko/20100101 Firefox/124.0"
    nmap_ua = "Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org/book/nse.html)"

    assert parse_user_agent(chrome_ua) == "Chrome"
    assert parse_user_agent(firefox_ua) == "Firefox"
    assert parse_user_agent(nmap_ua) == "Security Scanner (Nmap)"
    assert parse_user_agent(None) == "System Agent"
    assert parse_user_agent("some random bot") == "Generic Client"
