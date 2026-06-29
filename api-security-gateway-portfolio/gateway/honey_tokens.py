"""
Honey Token Module
Issue believable fake credentials only to high-risk clients and capture
complete attacker fingerprints when those credentials are reused.
"""

import hashlib
import logging
import os
import random
import string
from datetime import datetime
from typing import Dict, List, Optional, Tuple


logger = logging.getLogger(__name__)


try:
    import geoip2.database

    GEOIP_AVAILABLE = True
    GEOIP_DB_PATH = os.path.join(os.path.dirname(__file__), "GeoLite2-City.mmdb")
    geoip_reader = geoip2.database.Reader(GEOIP_DB_PATH) if os.path.exists(GEOIP_DB_PATH) else None
    if geoip_reader is None:
        GEOIP_AVAILABLE = False
        logger.warning(f"GeoIP database not found at {GEOIP_DB_PATH}")
except ImportError:
    GEOIP_AVAILABLE = False
    geoip_reader = None
    logger.warning("geoip2 module not installed. Geo lookups disabled.")

try:
    from user_agents import parse as parse_user_agent

    UA_AVAILABLE = True
except ImportError:
    UA_AVAILABLE = False
    parse_user_agent = None


class HoneyTokenManager:
    ATTACK_ICONS = {
        "enumeration": "[enum]",
        "credential_stuffing": "[creds]",
        "web_scraping": "[scrape]",
        "scraping": "[scrape]",
        "flooding": "[flood]",
        "automation": "[bot]",
        "token_abuse": "[token]",
        "session_hijack": "[session]",
        "low_and_slow": "[slow]",
        "distributed": "[dist]",
        "unknown": "[trap]"
    }

    def __init__(self):
        self.honeytokens: Dict[str, dict] = {}
        self.caught_attackers: List[dict] = []
        self.issued_tokens: Dict[str, str] = {}
        self._initialize_tokens()
        logger.info("HoneyTokenManager initialized")

    def _initialize_tokens(self):
        fake_users = [
            {"username": "jsmith", "email": "john.smith@example.com", "id": 1001},
            {"username": "mjohnson", "email": "mary.johnson@example.com", "id": 1002},
            {"username": "bwilliams", "email": "bob.williams@example.com", "id": 1003},
            {"username": "jbrown", "email": "james.brown@example.com", "id": 1004},
            {"username": "mjones", "email": "michael.jones@example.com", "id": 1005},
            {"username": "rgarcia", "email": "rosa.garcia@example.com", "id": 1006},
            {"username": "dmiller", "email": "david.miller@example.com", "id": 1007},
        ]

        for user in fake_users:
            token = self._generate_token(user["username"])
            refresh_token = self._generate_token(f"{user['username']}_refresh")
            self.honeytokens[token] = {
                "type": "honeytoken",
                "username": user["username"],
                "email": user["email"],
                "user_id": user["id"],
                "role": "user",
                "refresh_token": refresh_token,
                "created": datetime.now(),
                "used": False,
                "issued_to": None,
                "issued_at": None,
                "issued_ip": None,
                "issued_ua": None,
                "used_at": None,
                "used_by": None,
                "used_ua": None,
                "attack_type": "unknown",
                "used_details": None
            }

    def _generate_token(self, username: str) -> str:
        random_part = "".join(random.choices(string.ascii_letters + string.digits, k=32))
        return f"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.{username}.{random_part}"

    def get_attack_icon(self, attack_type: str) -> str:
        return self.ATTACK_ICONS.get((attack_type or "unknown").lower(), "[trap]")

    def _parse_user_agent(self, user_agent: str) -> Dict[str, object]:
        details = {
            "raw": user_agent,
            "os": "Unknown",
            "os_version": "Unknown",
            "browser": "Unknown",
            "browser_version": "Unknown",
            "device_type": "Unknown",
            "is_mobile": False,
            "is_tablet": False,
            "is_desktop": True,
            "is_bot": False,
        }

        if UA_AVAILABLE and parse_user_agent is not None:
            try:
                parsed = parse_user_agent(user_agent)
                details["os"] = parsed.os.family or "Unknown"
                details["os_version"] = parsed.os.version_string or "Unknown"
                details["browser"] = parsed.browser.family or "Unknown"
                details["browser_version"] = parsed.browser.version_string or "Unknown"
                details["device_type"] = parsed.device.family or "Unknown"
                details["is_mobile"] = parsed.is_mobile
                details["is_tablet"] = parsed.is_tablet
                details["is_desktop"] = parsed.is_pc
                details["is_bot"] = parsed.is_bot
                return details
            except Exception:
                pass

        ua_lower = (user_agent or "").lower()
        if "windows" in ua_lower:
            details["os"] = "Windows"
        elif "mac" in ua_lower:
            details["os"] = "macOS"
        elif "linux" in ua_lower:
            details["os"] = "Linux"
        elif "android" in ua_lower:
            details["os"] = "Android"
            details["is_mobile"] = True
            details["is_desktop"] = False
        elif "iphone" in ua_lower or "ipad" in ua_lower:
            details["os"] = "iOS"
            details["is_mobile"] = "iphone" in ua_lower
            details["is_tablet"] = "ipad" in ua_lower
            details["is_desktop"] = False

        if "chrome" in ua_lower and "edg" not in ua_lower:
            details["browser"] = "Chrome"
        elif "firefox" in ua_lower:
            details["browser"] = "Firefox"
        elif "safari" in ua_lower and "chrome" not in ua_lower:
            details["browser"] = "Safari"
        elif "edg" in ua_lower:
            details["browser"] = "Edge"

        if details["is_mobile"]:
            details["device_type"] = "Mobile"
        elif details["is_tablet"]:
            details["device_type"] = "Tablet"
        else:
            details["device_type"] = "Desktop"

        return details

    def _extract_ip_details(self, ip: str, request_headers: Dict) -> Dict[str, object]:
        forwarded = request_headers.get("x-forwarded-for") or request_headers.get("X-Forwarded-For")
        real_ip = forwarded.split(",")[0].strip() if forwarded else ip

        details = {
            "ip": ip,
            "real_ip": real_ip,
            "forwarded_for": forwarded,
            "is_proxy": bool(forwarded or request_headers.get("via") or request_headers.get("cf-ray")),
            "is_vpn": bool(forwarded or request_headers.get("via") or request_headers.get("cf-ray")),
            "country": None,
            "country_code": None,
            "city": None,
            "latitude": None,
            "longitude": None,
            "timezone": None,
            "postal_code": None,
            "continent": None,
        }

        if GEOIP_AVAILABLE and geoip_reader is not None and real_ip not in {"unknown", "127.0.0.1", "::1"}:
            try:
                geo_data = geoip_reader.city(real_ip)
                details["country"] = geo_data.country.name
                details["country_code"] = geo_data.country.iso_code
                details["city"] = geo_data.city.name
                details["latitude"] = geo_data.location.latitude
                details["longitude"] = geo_data.location.longitude
                details["timezone"] = geo_data.location.time_zone
                details["postal_code"] = geo_data.postal.code
                details["continent"] = geo_data.continent.name
            except Exception:
                pass

        return details

    def _build_device_fingerprint(self, ip: str, user_agent: str) -> str:
        raw = f"{ip}|{user_agent}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()

    def _find_honeytoken_by_credential(self, credential: str) -> Tuple[Optional[str], Optional[dict]]:
        if credential in self.honeytokens:
            return credential, self.honeytokens[credential]

        normalized = credential.strip().lower()
        for token, data in self.honeytokens.items():
            if data.get("username", "").lower() == normalized:
                return token, data
            if data.get("email", "").lower() == normalized:
                return token, data
            if data.get("refresh_token", "") == credential:
                return token, data
        return None, None

    def get_honey_token_for_client(
        self,
        client_id: str,
        client_ip: str,
        user_agent: str,
        attack_type: str = "unknown"
    ) -> Optional[Dict]:
        if client_id in self.issued_tokens:
            token = self.issued_tokens[client_id]
            if token in self.honeytokens:
                return self._format_response(token)

        for token, data in self.honeytokens.items():
            if not data.get("issued_to"):
                data["issued_to"] = client_id
                data["issued_at"] = datetime.now()
                data["issued_ip"] = client_ip
                data["issued_ua"] = user_agent
                data["attack_type"] = attack_type or "unknown"
                self.issued_tokens[client_id] = token
                logger.warning(
                    "%s Honeytoken issued to %s for %s",
                    self.get_attack_icon(attack_type),
                    client_id,
                    attack_type or "unknown"
                )
                return self._format_response(token)

        token = self._generate_token("fallback")
        self.honeytokens[token] = {
            "type": "honeytoken",
            "username": "fallback",
            "email": "fallback@example.com",
            "user_id": 9999,
            "role": "user",
            "refresh_token": self._generate_token("fallback_refresh"),
            "created": datetime.now(),
            "used": False,
            "issued_to": client_id,
            "issued_at": datetime.now(),
            "issued_ip": client_ip,
            "issued_ua": user_agent,
            "used_at": None,
            "used_by": None,
            "used_ua": None,
            "attack_type": attack_type or "unknown",
            "used_details": None
        }
        self.issued_tokens[client_id] = token
        return self._format_response(token)

    def _format_response(self, token: str) -> Dict:
        data = self.honeytokens[token]
        return {
            "access_token": token,
            "token_type": "Bearer",
            "expires_in": 3600,
            "user": {
                "id": data["user_id"],
                "username": data["username"],
                "email": data["email"],
                "role": data.get("role", "user")
            }
        }

    def check_token_access(self, token: str, client_id: str, endpoint: str) -> bool:
        if token not in self.honeytokens:
            return False

        token_data = self.honeytokens[token]
        token_data["used"] = True
        token_data["used_by"] = client_id
        token_data["used_at"] = datetime.now()
        token_data["used_details"] = {
            "attacker_client_id": client_id,
            "attacker_endpoint": endpoint,
            "attack_type": token_data.get("attack_type", "unknown"),
            "honeytoken_used": token[:50]
        }
        return True

    def check_login_attempt(self, credential: str, request_data: Dict) -> bool:
        token, token_data = self._find_honeytoken_by_credential(credential)
        if not token or not token_data:
            return False

        now = datetime.now()
        headers = request_data.get("headers", {}) or {}
        user_agent = request_data.get("user_agent", "unknown")
        ip = request_data.get("ip", "unknown")
        real_ip = request_data.get("real_ip", ip)

        ua_details = self._parse_user_agent(user_agent)
        ip_details = self._extract_ip_details(real_ip, headers)
        original_attack_type = token_data.get("attack_type", "unknown")

        attacker_info = {
            "caught_at": now.isoformat(),
            "caught_timestamp": now.timestamp(),
            "attacker_ip": ip,
            "attacker_real_ip": ip_details.get("real_ip", real_ip),
            "attacker_country": ip_details.get("country"),
            "attacker_city": ip_details.get("city"),
            "attacker_os": ua_details.get("os"),
            "attacker_browser": ua_details.get("browser"),
            "attacker_device_type": ua_details.get("device_type"),
            "attack_type": original_attack_type,
            "honeytoken_used": token[:50],
            "token_username": token_data.get("username"),
            "token_email": token_data.get("email"),
            "token_id": token_data.get("user_id"),
            "issued_to": token_data.get("issued_to"),
            "issued_at": token_data.get("issued_at").isoformat() if token_data.get("issued_at") else None,
            "issued_ip": token_data.get("issued_ip"),
            "attacker_user_agent": user_agent,
            "attacker_browser_version": ua_details.get("browser_version"),
            "attacker_os_version": ua_details.get("os_version"),
            "attacker_device_fingerprint": self._build_device_fingerprint(
                ip_details.get("real_ip", real_ip),
                user_agent
            ),
            "attacker_is_mobile": ua_details.get("is_mobile", False),
            "attacker_is_tablet": ua_details.get("is_tablet", False),
            "attacker_is_desktop": ua_details.get("is_desktop", True),
            "attacker_is_bot": ua_details.get("is_bot", False),
            "attacker_forwarded_for": ip_details.get("forwarded_for"),
            "attacker_is_proxy": ip_details.get("is_proxy", False),
            "attacker_is_vpn": ip_details.get("is_vpn", False),
            "attacker_country_code": ip_details.get("country_code"),
            "attacker_latitude": ip_details.get("latitude"),
            "attacker_longitude": ip_details.get("longitude"),
            "attacker_timezone": ip_details.get("timezone"),
            "attacker_postal_code": ip_details.get("postal_code"),
            "attacker_continent": ip_details.get("continent"),
            "attacker_endpoint": request_data.get("endpoint", "unknown"),
            "attacker_headers": {
                "accept": headers.get("accept"),
                "accept_language": headers.get("accept-language"),
                "accept_encoding": headers.get("accept-encoding"),
                "connection": headers.get("connection"),
                "origin": headers.get("origin"),
                "referer": headers.get("referer"),
            },
            "login_payload": request_data.get("body", {})
        }

        token_data["used"] = True
        token_data["used_by"] = ip_details.get("real_ip", real_ip)
        token_data["used_at"] = now
        token_data["used_ua"] = user_agent
        token_data["used_details"] = attacker_info

        self.caught_attackers.append(attacker_info)

        logger.critical(
            "%s Honeytoken login detected from %s using %s",
            self.get_attack_icon(original_attack_type),
            attacker_info["attacker_real_ip"],
            attacker_info["attacker_device_type"]
        )
        return True

    def get_caught_attackers(self) -> List[Dict]:
        return self.caught_attackers

    def get_attackers_by_type(self, attack_type: str) -> List[Dict]:
        return [attacker for attacker in self.caught_attackers if attacker.get("attack_type") == attack_type]

    def get_attackers_summary(self) -> Dict:
        total = len(self.caught_attackers)
        if total == 0:
            return {"total": 0, "attackers": []}

        ips = {}
        for attacker in self.caught_attackers:
            ip = attacker.get("attacker_real_ip", attacker.get("attacker_ip", "unknown"))
            ips.setdefault(ip, []).append(attacker)

        return {
            "total": total,
            "unique_ips": len(ips),
            "attackers_by_type": {
                "enumeration": len(self.get_attackers_by_type("enumeration")),
                "credential_stuffing": len(self.get_attackers_by_type("credential_stuffing")),
                "low_and_slow": len(self.get_attackers_by_type("low_and_slow")),
                "scraping": len(self.get_attackers_by_type("scraping")),
                "flooding": len(self.get_attackers_by_type("flooding")),
                "automation": len(self.get_attackers_by_type("automation")),
                "token_abuse": len(self.get_attackers_by_type("token_abuse")),
                "session_hijack": len(self.get_attackers_by_type("session_hijack")),
                "unknown": len(self.get_attackers_by_type("unknown"))
            },
            "repeat_offenders": {ip: len(attempts) for ip, attempts in ips.items() if len(attempts) > 1}
        }

    def is_honey_token(self, token: str) -> bool:
        return token in self.honeytokens

    def get_accessed_tokens(self) -> List[Dict]:
        accessed = []
        for token, data in self.honeytokens.items():
            if data.get("used", False):
                accessed.append({
                    "token": token[:40] + "...",
                    "accessed_by": data.get("used_by", "unknown"),
                    "access_time": data.get("used_at"),
                    "token_type": "honeytoken",
                    "username": data.get("username"),
                    "attack_type": data.get("attack_type", "unknown"),
                    "attacker_os": (data.get("used_details") or {}).get("attacker_os", "Unknown")
                })
        return accessed

    def get_stats(self) -> dict:
        return {
            "total_honeytokens": len(self.honeytokens),
            "issued_tokens": len([token for token in self.honeytokens.values() if token.get("issued_to")]),
            "used_tokens": len([token for token in self.honeytokens.values() if token.get("used")]),
            "attackers_caught": len(self.caught_attackers),
            "attackers_by_type": {
                "enumeration": len(self.get_attackers_by_type("enumeration")),
                "credential_stuffing": len(self.get_attackers_by_type("credential_stuffing")),
                "low_and_slow": len(self.get_attackers_by_type("low_and_slow")),
                "scraping": len(self.get_attackers_by_type("scraping")),
                "flooding": len(self.get_attackers_by_type("flooding")),
                "automation": len(self.get_attackers_by_type("automation")),
                "token_abuse": len(self.get_attackers_by_type("token_abuse")),
                "session_hijack": len(self.get_attackers_by_type("session_hijack")),
                "unknown": len(self.get_attackers_by_type("unknown"))
            }
        }

    def get_attacker_by_ip(self, ip: str) -> Optional[Dict]:
        for attacker in self.caught_attackers:
            if attacker.get("attacker_ip") == ip or attacker.get("attacker_real_ip") == ip:
                return attacker
        return None

    def get_attacker_by_token(self, token_prefix: str) -> Optional[Dict]:
        for attacker in self.caught_attackers:
            if attacker.get("honeytoken_used", "").startswith(token_prefix):
                return attacker
        return None
