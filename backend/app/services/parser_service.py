import ipaddress
from functools import lru_cache
from pathlib import Path
from typing import Optional, Tuple

import geoip2.database
from geoip2.errors import AddressNotFoundError

from app.core.config import settings
from app.core.logging import logger

_GEOIP_DB_WARNING_LOGGED = False


@lru_cache(maxsize=1)
def _open_geoip_database(path: str):
    try:
        return geoip2.database.Reader(path)
    except (OSError, ValueError) as error:
        logger.error("Could not open GeoLite2 database at %s: %s", path, error)
        return None


def _geoip_database_path() -> Path:
    path = Path(settings.GEOIP_DB_PATH)
    if not path.is_absolute():
        path = Path(__file__).resolve().parents[3] / path
    return path


def resolve_geoip_location(
    ip: Optional[str],
) -> Tuple[str, Optional[float], Optional[float]]:
    global _GEOIP_DB_WARNING_LOGGED

    if not ip:
        return "Unknown", None, None

    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        logger.warning("Skipping GeoIP lookup for invalid IP address: %s", ip)
        return "Unknown", None, None

    if address.is_loopback:
        return "Localhost", None, None
    if address.is_private or address.is_link_local:
        return "Local Network", None, None
    if not address.is_global:
        return "Unknown", None, None

    database_path = _geoip_database_path()
    if not database_path.is_file():
        if not _GEOIP_DB_WARNING_LOGGED:
            logger.warning(
                "GeoLite2 database not found at %s; external IP locations will be Unknown.",
                database_path,
            )
            _GEOIP_DB_WARNING_LOGGED = True
        return "Unknown", None, None

    reader = _open_geoip_database(str(database_path))
    if reader is None:
        return "Unknown", None, None

    try:
        response = reader.city(str(address))
    except AddressNotFoundError:
        return "Unknown", None, None
    except Exception:
        logger.exception("GeoIP lookup failed for %s", address)
        return "Unknown", None, None

    country = response.country.name or response.registered_country.name or "Unknown"
    location = response.location
    return country, location.latitude, location.longitude


def resolve_geoip(ip: Optional[str]) -> str:
    return resolve_geoip_location(ip)[0]


def close_geoip_database() -> None:
    if _open_geoip_database.cache_info().currsize:
        reader = _open_geoip_database(str(_geoip_database_path()))
        if reader is not None:
            reader.close()
        _open_geoip_database.cache_clear()


def parse_user_agent(ua_string: Optional[str]) -> str:
    if not ua_string:
        return "System Agent"

    ua_lower = ua_string.lower()
    if "edge" in ua_lower or "edg/" in ua_lower:
        return "Edge"
    if "firefox" in ua_lower:
        return "Firefox"
    if "chrome" in ua_lower and "safari" in ua_lower:
        return "Chrome"
    if "safari" in ua_lower:
        return "Safari"
    if "curl" in ua_lower:
        return "cURL Client"
    if "postman" in ua_lower:
        return "Postman Client"
    if "nmap" in ua_lower:
        return "Security Scanner (Nmap)"

    return "Generic Client"
