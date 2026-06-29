from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse
from typing import Any, Dict, List, Optional
import asyncio
from collections import defaultdict, deque
from datetime import datetime, timedelta
import hashlib
import json
import logging
import os
import pickle
import re
import time

import requests

from models import Action, ClientRequest, MitigationAction, RiskLevel
from behaviour_analyzer import BehaviourAnalyzer
from ai_model import AIBehaviorModel
from honey_tokens import HoneyTokenManager
from config import Config


os.makedirs("logs", exist_ok=True)

logging.basicConfig(
    level=logging.INFO,
    handlers=[
        logging.FileHandler("logs/gateway.log"),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)


def _cors_headers(**extra_headers) -> Dict[str, str]:
    headers = {
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Allow-Credentials": "true"
    }
    headers.update(extra_headers)
    return headers


class APISecurityGateway:
    ACTION_RANK = {
        Action.ALLOW: 0,
        Action.THROTTLE: 1,
        Action.BLOCK: 2
    }
    ENTITY_PRIORITY = {
        "credential_stuffing": ["account", "token", "ip", "client", "device", "session"],
        "token_abuse": ["token", "ip", "client", "device", "account", "session"],
        "session_hijack": ["session", "device", "ip", "client", "account", "token"],
        "flooding": ["ip", "client", "device", "token", "session", "account"],
        "enumeration": ["client", "ip", "device", "session", "account", "token"],
        "scraping": ["client", "ip", "device", "session", "account", "token"],
        "automation": ["device", "client", "ip", "session", "account", "token"],
        "low_and_slow": ["account", "client", "device", "session", "ip", "token"],
        "unknown": ["client", "ip", "device", "session", "account", "token"],
        "normal": ["client", "ip", "device", "session", "account", "token"]
    }

    def __init__(self, app: FastAPI, backend_api_url: str = Config.BACKEND_API_URL):
        self.app = app
        self.backend_api_url = backend_api_url
        self.behaviour_analyzer = BehaviourAnalyzer()
        self.ai_model = AIBehaviorModel(
            contamination=Config.AI_CONTAMINATION,
            update_interval=Config.AI_UPDATE_INTERVAL
        )
        self.honey_token_manager = HoneyTokenManager()

        self.client_profiles: Dict[str, dict] = defaultdict(dict)
        self.client_actions: Dict[str, MitigationAction] = {}
        self.request_counts: Dict[str, list] = defaultdict(list)
        self.total_requests = 0

        self.cumulative_scores: Dict[str, int] = defaultdict(int)
        self.last_request_time: Dict[str, datetime] = {}
        self.violation_counts: Dict[str, int] = defaultdict(int)
        self.last_scored_client_id: Optional[str] = None
        self.last_focus_entity_key: Optional[str] = None

        self.throttled_clients_set: set[str] = set()
        self.blocked_clients_set: set[str] = set()

        self.rate_limit_requests = Config.RATE_LIMIT_REQUESTS
        self.rate_limit_window = Config.RATE_LIMIT_WINDOW

        self.whitelisted_clients = set()
        self.trusted_browser_sessions: Dict[str, dict] = {}

        self.entity_scores: Dict[str, int] = defaultdict(int)
        self.entity_last_score_update: Dict[str, datetime] = {}
        self.entity_profiles: Dict[str, dict] = defaultdict(dict)
        self.entity_enforcement: Dict[str, dict] = defaultdict(
            lambda: {
                "throttle_until": None,
                "block_until": None,
                "offense_count": 0,
                "current_action": Action.ALLOW.value,
                "last_attack_type": "normal",
                "last_reason": "",
                "updated_at": None
            }
        )
        self.entity_relationships: Dict[str, set[str]] = defaultdict(set)
        self.entity_request_totals: Dict[str, int] = defaultdict(int)
        self.entity_request_history: Dict[str, deque] = defaultdict(lambda: deque(maxlen=25))

        self.incident_cases: List[dict] = []
        self.active_incidents: Dict[str, dict] = {}
        self.incident_counter = 0
        self.security_events: deque = deque(maxlen=300)
        self.last_alert: Optional[dict] = None

        self.start_time = time.time()

        self.setup_middleware()
        self.setup_internal_endpoints()

    def is_browser_whitelisted(self, client_id: str) -> bool:
        if client_id.startswith("client:browser_"):
            return True
        if client_id in self.whitelisted_clients:
            return True
        return False

    def setup_internal_endpoints(self):
        @self.app.post("/api/gateway/whitelist/{client_id}")
        async def whitelist_client(client_id: str):
            if not client_id.startswith("client:"):
                client_id = f"client:{client_id}"
            self.add_to_whitelist(client_id)
            return {"status": "whitelisted", "client_id": client_id}

        @self.app.get("/api/gateway/whitelist/status")
        async def get_whitelist_status():
            return {
                "whitelisted_count": len(self.whitelisted_clients),
                "trusted_browsers": len(self.trusted_browser_sessions),
                "whitelisted_ids": list(self.whitelisted_clients)
            }

        @self.app.delete("/api/gateway/whitelist/{client_id}")
        async def remove_whitelist(client_id: str):
            if not client_id.startswith("client:"):
                client_id = f"client:{client_id}"
            self.remove_from_whitelist(client_id)
            return {"status": "removed", "client_id": client_id}

        @self.app.get("/api/gateway/entities")
        async def get_entity_stats(limit: int = 10):
            return self.get_entity_stats(limit)

        @self.app.get("/api/gateway/incidents")
        async def get_incidents(status: str = "all", limit: int = 25):
            return self.get_incidents(status=status, limit=limit)

        @self.app.get("/api/gateway/incidents/export")
        async def export_incidents():
            return self.export_incident_report()

        @self.app.get("/api/gateway/security-events")
        async def get_security_events(limit: int = 50):
            return self.get_security_events(limit)

    def add_to_whitelist(self, client_id: str):
        self.whitelisted_clients.add(client_id)
        logger.info("Added %s to whitelist", client_id)

    def remove_from_whitelist(self, client_id: str):
        if client_id in self.whitelisted_clients:
            self.whitelisted_clients.remove(client_id)
            logger.info("Removed %s from whitelist", client_id)

    def is_browser_request(self, request: Request) -> bool:
        user_agent = request.headers.get("User-Agent", "").lower()
        browser_patterns = [
            r"chrome", r"firefox", r"safari", r"edge", r"opera",
            r"brave", r"vivaldi", r"mobile", r"android", r"iphone",
            r"ipad", r"windows", r"macintosh", r"linux"
        ]
        attack_patterns = [
            r"curl", r"wget", r"python", r"postman", r"insomnia",
            r"burp", r"nikto", r"nmap", r"sqlmap", r"go-http-client",
            r"java", r"perl", r"ruby", r"php", r"scrapy", r"beautifulsoup"
        ]

        for pattern in attack_patterns:
            if re.search(pattern, user_agent):
                return False
        for pattern in browser_patterns:
            if re.search(pattern, user_agent):
                return True
        return len(user_agent) > 20

    def _normalize_auth_token(self, auth_value: Optional[str]) -> Optional[str]:
        if not auth_value or not isinstance(auth_value, str):
            return None
        normalized = auth_value.strip()
        if normalized.lower().startswith("bearer "):
            normalized = normalized[7:].strip()
        return normalized or None

    def _hash_token(self, token: str) -> str:
        return hashlib.sha256(token.encode("utf-8")).hexdigest()[:16]

    def _hash_device_fingerprint(self, request: Request, user_agent: str) -> str:
        parts = [
            user_agent or "",
            request.headers.get("Accept-Language", ""),
            request.headers.get("X-Timezone", ""),
            request.headers.get("Sec-CH-UA-Platform", ""),
            request.headers.get("Sec-CH-UA-Mobile", ""),
        ]
        return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()[:20]

    def _extract_account_identifier(self, request: Request, body: Optional[dict]) -> Optional[str]:
        header_candidates = [
            request.headers.get("X-Account-ID"),
            request.headers.get("X-User-ID"),
            request.headers.get("X-Username"),
            request.headers.get("X-User-Email")
        ]
        for value in header_candidates:
            if isinstance(value, str) and value.strip():
                return value.strip().lower()

        if not isinstance(body, dict):
            return None

        for key in ("username", "email", "user", "account"):
            value = body.get(key)
            if isinstance(value, str) and value.strip():
                return value.strip().lower()
        return None

    def _build_request_context(
        self,
        request: Request,
        client_id: str,
        body: Optional[dict] = None
    ) -> dict:
        client_ip = request.client.host if request.client else "unknown"
        forwarded = request.headers.get("X-Forwarded-For")
        real_ip = forwarded.split(",")[0].strip() if forwarded else client_ip
        user_agent = request.headers.get("User-Agent", "unknown")
        auth_token = self._normalize_auth_token(request.headers.get("Authorization"))
        session_id = request.headers.get("X-Session-ID")
        account_id = self._extract_account_identifier(request, body)
        device_fingerprint = self._hash_device_fingerprint(request, user_agent)

        return {
            "client_id": client_id,
            "client_ip": client_ip,
            "real_ip": real_ip,
            "forwarded_for": forwarded,
            "user_agent": user_agent,
            "session_id": session_id,
            "auth_token": auth_token,
            "account_id": account_id,
            "device_fingerprint": device_fingerprint,
            "request_path": request.url.path,
            "request_method": request.method,
            "request_headers": dict(request.headers),
            "request_body": body or {}
        }

    def _entity_key(self, entity_type: str, value: str) -> str:
        return f"{entity_type}::{value}"

    def _entity_display(self, entity_type: str, value: str) -> str:
        if entity_type == "token":
            return f"token:{value[:10]}"
        if entity_type == "device":
            return f"device:{value[:10]}"
        return value

    def _build_identity_entities(self, context: dict) -> List[dict]:
        raw_entities = [
            ("client", context["client_id"]),
            ("ip", context["real_ip"]),
            ("device", context["device_fingerprint"]),
        ]
        if context.get("account_id"):
            raw_entities.append(("account", context["account_id"]))
        if context.get("session_id"):
            raw_entities.append(("session", context["session_id"]))
        if context.get("auth_token"):
            raw_entities.append(("token", self._hash_token(context["auth_token"])))

        entities = []
        seen = set()
        for entity_type, value in raw_entities:
            if not value:
                continue
            key = self._entity_key(entity_type, value)
            if key in seen:
                continue
            seen.add(key)
            entities.append({
                "type": entity_type,
                "value": value,
                "key": key,
                "display": self._entity_display(entity_type, value)
            })
        return entities

    def _touch_entities(self, entities: List[dict], context: dict):
        now = datetime.now()
        for entity in entities:
            key = entity["key"]
            self.entity_request_totals[key] += 1
            self.entity_profiles[key].update({
                "type": entity["type"],
                "value": entity["value"],
                "display": entity["display"],
                "first_seen": self.entity_profiles[key].get("first_seen", now.isoformat()),
                "last_seen": now.isoformat(),
                "request_count": self.entity_request_totals[key],
                "last_ip": context.get("real_ip"),
                "last_client_id": context.get("client_id"),
                "last_user_agent": context.get("user_agent"),
            })
            if entity["type"] == "account":
                self.entity_profiles[key]["account_id"] = entity["value"]
            if entity["type"] == "session":
                self.entity_profiles[key]["session_id"] = entity["value"]
            if entity["type"] == "token":
                self.entity_profiles[key]["token_hash"] = entity["value"]
            if entity["type"] == "device":
                self.entity_profiles[key]["device_fingerprint"] = entity["value"]

            self.entity_request_history[key].append({
                "timestamp": now.isoformat(),
                "endpoint": context.get("request_path"),
                "method": context.get("request_method")
            })

        entity_keys = [entity["key"] for entity in entities]
        for key in entity_keys:
            self.entity_relationships[key].update(other for other in entity_keys if other != key)

    def apply_score_decay(self, client_id: str) -> int:
        current_score = self.cumulative_scores.get(client_id, 0)
        last_time = self.last_request_time.get(client_id)

        if last_time and current_score > 0:
            minutes_passed = (datetime.now() - last_time).total_seconds() / 60
            decay = int(minutes_passed * 2)
            if decay > 0:
                new_score = max(0, current_score - decay)
                if new_score != current_score:
                    logger.info("Score decay for %s: %s -> %s", client_id, current_score, new_score)
                return new_score
        return current_score

    def _apply_entity_score_decay(self, entity_key: str) -> int:
        now = datetime.now()
        current_score = self.entity_scores.get(entity_key, 0)
        last_time = self.entity_last_score_update.get(entity_key)

        if current_score <= 0:
            self.entity_last_score_update[entity_key] = now
            return 0

        if last_time:
            minutes_passed = (now - last_time).total_seconds() / 60
            decay = int(minutes_passed * 2)
            if decay > 0:
                current_score = max(0, current_score - decay)
                self.entity_scores[entity_key] = current_score
        self.entity_last_score_update[entity_key] = now
        return current_score

    def _get_entity_score(self, entity_key: str) -> int:
        return self._apply_entity_score_decay(entity_key)

    def _get_entity_scores(self, entities: List[dict]) -> Dict[str, int]:
        return {entity["key"]: self._get_entity_score(entity["key"]) for entity in entities}

    def _current_entity_action(self, entity_key: str) -> tuple[Action, Optional[datetime]]:
        now = datetime.now()
        state = self.entity_enforcement[entity_key]
        block_until = state.get("block_until")
        throttle_until = state.get("throttle_until")

        if block_until and block_until <= now:
            state["block_until"] = None
            block_until = None
        if throttle_until and throttle_until <= now:
            state["throttle_until"] = None
            throttle_until = None

        if block_until:
            return Action.BLOCK, block_until
        if throttle_until:
            return Action.THROTTLE, throttle_until
        return Action.ALLOW, None

    def _select_primary_entity(self, entities: List[dict], attack_type: str) -> dict:
        preferred_order = self.ENTITY_PRIORITY.get(attack_type or "unknown", self.ENTITY_PRIORITY["unknown"])
        by_type = {entity["type"]: entity for entity in entities}
        for entity_type in preferred_order:
            if entity_type in by_type:
                return by_type[entity_type]
        return entities[0]

    def _stronger_action(self, left: Action, right: Action) -> Action:
        return left if self.ACTION_RANK[left] >= self.ACTION_RANK[right] else right

    def _get_action_for_client(self, client_id: str, abuse_score: int) -> Action:
        _ = client_id
        if abuse_score >= 75:
            return Action.BLOCK
        if abuse_score >= 50:
            return Action.THROTTLE
        return Action.ALLOW

    def _score_to_risk(self, score: int) -> RiskLevel:
        if score >= 75:
            return RiskLevel.BLOCKED
        if score >= 50:
            return RiskLevel.HIGH
        if score >= 25:
            return RiskLevel.MEDIUM
        return RiskLevel.LOW

    def _calculate_violation_increment(self, rule_score: float, ai_score: float) -> int:
        if rule_score > 0 or ai_score > 5:
            return min(1 + int(rule_score / 30), 3)
        return 0

    def _extract_login_credentials(self, body: dict) -> List[str]:
        candidates = [
            body.get("token"),
            body.get("access_token"),
            body.get("refresh_token"),
            body.get("password"),
            body.get("username"),
            body.get("email")
        ]
        return [value for value in candidates if isinstance(value, str) and value.strip()]

    def _throttle_delay_for_score(self, score: int) -> str:
        if score >= 75:
            return "blocked"
        if score >= 60:
            return "1.0s"
        if score >= 50:
            return "0.5s"
        return "none"

    def _rate_limit_entity_key(self, context: dict) -> str:
        return context.get("real_ip") or context.get("client_id")

    def _check_rate_limit(self, rate_limit_key: str) -> Action:
        now = time.time()
        self.request_counts[rate_limit_key] = [
            timestamp for timestamp in self.request_counts[rate_limit_key]
            if now - timestamp < self.rate_limit_window
        ]
        if len(self.request_counts[rate_limit_key]) >= self.rate_limit_requests:
            return Action.THROTTLE
        self.request_counts[rate_limit_key].append(now)
        return Action.ALLOW

    def _enforcement_duration_seconds(self, action: Action, score: int, offense_count: int) -> int:
        if action == Action.THROTTLE:
            base_duration = 30 if score < 60 else 60
        else:
            base_duration = 120 if score < 90 else 240

        multiplier = min(1 + max(offense_count - 1, 0) * 0.75, 4)
        return int(base_duration * multiplier)

    def _related_entities_payload(self, entities: List[dict]) -> List[dict]:
        payload = []
        for entity in entities:
            key = entity["key"]
            action, until = self._current_entity_action(key)
            payload.append({
                "entity_type": entity["type"],
                "entity_key": key,
                "display": entity["display"],
                "score": self._get_entity_score(key),
                "current_action": action.value,
                "until": until.isoformat() if until else None,
                "request_count": self.entity_request_totals.get(key, 0)
            })
        return payload

    def _severity_for_event(self, action: Action, score: int, honeytoken_triggered: bool = False) -> str:
        if honeytoken_triggered:
            return "critical"
        if action == Action.BLOCK or score >= 75:
            return "critical"
        if action == Action.THROTTLE or score >= 50:
            return "high"
        if score >= 25:
            return "medium"
        return "low"

    def _recommended_action(self, action: Action, score: int, attack_type: str) -> str:
        if action == Action.BLOCK:
            return (
                f"Maintain the temporary block window, investigate related entities, and rotate any "
                f"credentials or sessions tied to the {attack_type or 'suspicious'} activity."
            )
        if action == Action.THROTTLE:
            return (
                f"Keep this identity under rate-limited observation, review repeated offender history, "
                f"and prepare escalation if the {attack_type or 'suspicious'} pattern continues."
            )
        if score >= 25:
            return (
                f"Keep the identity in watch mode, correlate linked IP/session/token activity, and monitor "
                f"for sustained {attack_type or 'anomalous'} behavior."
            )
        return "Continue monitoring. No active containment is required right now."

    def _record_security_event(self, event_type: str, severity: str, message: str, payload: dict):
        self.security_events.appendleft({
            "timestamp": datetime.now().isoformat(),
            "event_type": event_type,
            "severity": severity,
            "message": message,
            "payload": payload
        })

    def _upsert_incident_case(
        self,
        primary_entity: dict,
        entities: List[dict],
        action: Action,
        score: int,
        attack_type: str,
        reasons: List[str],
        context: dict,
        event_label: str,
        honeytoken_details: Optional[dict] = None
    ) -> dict:
        now = datetime.now()
        severity = self._severity_for_event(action, score, honeytoken_details is not None)
        case = self.active_incidents.get(primary_entity["key"])

        if not case:
            self.incident_counter += 1
            case = {
                "case_id": f"INC-{self.incident_counter:05d}",
                "status": "open",
                "severity": severity,
                "primary_entity": {
                    "entity_type": primary_entity["type"],
                    "entity_key": primary_entity["key"],
                    "display": primary_entity["display"]
                },
                "attack_type": attack_type or "unknown",
                "current_score": score,
                "current_action": action.value,
                "recommended_action": self._recommended_action(action, score, attack_type),
                "created_at": now.isoformat(),
                "updated_at": now.isoformat(),
                "occurrences": 0,
                "evidence": [],
                "related_entities": [],
                "timeline": []
            }
            self.active_incidents[primary_entity["key"]] = case
            self.incident_cases.append(case)

        case["status"] = "open" if action != Action.ALLOW or score >= 25 else "monitoring"
        case["severity"] = severity if severity != "low" else case.get("severity", "low")
        case["attack_type"] = attack_type or case.get("attack_type", "unknown")
        case["current_score"] = score
        case["current_action"] = action.value
        case["recommended_action"] = self._recommended_action(action, score, attack_type)
        case["updated_at"] = now.isoformat()
        case["occurrences"] = case.get("occurrences", 0) + 1
        case["evidence"] = reasons[:12]
        case["related_entities"] = self._related_entities_payload(entities)

        case["timeline"].append({
            "timestamp": now.isoformat(),
            "event": event_label,
            "severity": severity,
            "action": action.value,
            "score": score,
            "attack_type": attack_type or "unknown",
            "reason_summary": reasons[:6],
            "request": {
                "path": context.get("request_path"),
                "method": context.get("request_method"),
                "client_id": context.get("client_id"),
                "ip": context.get("real_ip"),
                "session_id": context.get("session_id"),
                "account_id": context.get("account_id"),
                "token_hash": self._hash_token(context["auth_token"]) if context.get("auth_token") else None,
                "device_fingerprint": context.get("device_fingerprint")
            }
        })

        if honeytoken_details:
            case["honeytoken_capture"] = honeytoken_details

        self.last_alert = {
            "case_id": case["case_id"],
            "severity": severity,
            "attack_type": attack_type or "unknown",
            "primary_entity": primary_entity["display"],
            "updated_at": now.isoformat()
        }
        self._record_security_event(
            event_type="incident",
            severity=severity,
            message=f"{event_label} for {primary_entity['display']}",
            payload={"case_id": case["case_id"], "attack_type": attack_type or "unknown", "score": score}
        )
        return case

    def _apply_action_window(
        self,
        primary_entity: dict,
        action: Action,
        score: int,
        attack_type: str,
        reasons: List[str],
        context: dict,
        entities: List[dict]
    ):
        if action == Action.ALLOW:
            return

        state = self.entity_enforcement[primary_entity["key"]]
        state["offense_count"] = state.get("offense_count", 0) + 1
        duration_seconds = self._enforcement_duration_seconds(action, score, state["offense_count"])
        until = datetime.now() + timedelta(seconds=duration_seconds)

        if action == Action.BLOCK:
            current_until = state.get("block_until")
            state["block_until"] = max(current_until, until) if current_until else until
            state["throttle_until"] = None
        elif action == Action.THROTTLE:
            current_until = state.get("throttle_until")
            state["throttle_until"] = max(current_until, until) if current_until else until

        state["current_action"] = action.value
        state["last_attack_type"] = attack_type or "unknown"
        state["last_reason"] = "; ".join(reasons[:6])
        state["updated_at"] = datetime.now().isoformat()

        event_label = "Temporary block window applied" if action == Action.BLOCK else "Throttle window applied"
        self._upsert_incident_case(primary_entity, entities, action, score, attack_type, reasons, context, event_label)

    def _get_active_entity_enforcement(self, entities: List[dict]) -> dict:
        strongest_action = Action.ALLOW
        strongest_entity = None
        strongest_until = None

        for entity in entities:
            action, until = self._current_entity_action(entity["key"])
            if self.ACTION_RANK[action] > self.ACTION_RANK[strongest_action]:
                strongest_action = action
                strongest_entity = entity
                strongest_until = until

        return {
            "action": strongest_action,
            "entity": strongest_entity,
            "until": strongest_until
        }

    def _log_decision(self, request: ClientRequest, action: MitigationAction):
        log_entry = (
            f"Client: {request.client_id}, Endpoint: {request.endpoint}, "
            f"Action: {action.action.value}, Risk: {action.risk_level.value}, "
            f"Score: {action.abuse_score}, Reason: {action.reason}"
        )
        if action.action == Action.BLOCK:
            logger.warning("BLOCKED: %s", log_entry)
        elif action.action == Action.THROTTLE:
            logger.info("THROTTLED: %s", log_entry)
        else:
            logger.debug("ALLOWED: %s", log_entry)

    async def _create_client_request(self, request: Request, client_id: str) -> ClientRequest:
        body = await request.body()
        return ClientRequest(
            client_id=client_id,
            endpoint=request.url.path,
            method=request.method,
            user_agent=request.headers.get("User-Agent"),
            auth_token=request.headers.get("Authorization"),
            query_params=dict(request.query_params),
            request_size=len(body),
            session_id=request.headers.get("X-Session-ID")
        )

    def _check_honey_tokens(self, request: Request, client_id: str) -> bool:
        for _, value in request.headers.items():
            if self.honey_token_manager.is_honey_token(value):
                return self.honey_token_manager.check_token_access(value, client_id, request.url.path)

        for _, value in request.query_params.items():
            if self.honey_token_manager.is_honey_token(value):
                return self.honey_token_manager.check_token_access(value, client_id, request.url.path)

        return False

    async def _evaluate_request_security(
        self,
        request: Request,
        client_id: str,
        context: dict,
        is_real_browser: bool
    ) -> dict:
        entities = self._build_identity_entities(context)
        self._touch_entities(entities, context)

        active_window = self._get_active_entity_enforcement(entities)
        if active_window["action"] == Action.BLOCK:
            primary_entity = active_window["entity"] or self._select_primary_entity(entities, "unknown")
            score = max(self._get_entity_score(primary_entity["key"]), 75)
            self.last_scored_client_id = client_id
            self.last_focus_entity_key = primary_entity["key"]
            self.cumulative_scores[client_id] = score
            self.last_request_time[client_id] = datetime.now()
            self.blocked_clients_set.add(client_id)
            self._upsert_incident_case(
                primary_entity,
                entities,
                Action.BLOCK,
                score,
                self.entity_enforcement[primary_entity["key"]].get("last_attack_type", "unknown"),
                ["Previously blocked identity still within active block window"],
                context,
                "Existing block window enforced"
            )
            return {
                "allowed": False,
                "action": Action.BLOCK,
                "risk_level": RiskLevel.BLOCKED,
                "message": "Access blocked by active enforcement window",
                "headers": _cors_headers(**{"X-Abuse-Score": str(score), "X-Enforcement": "block-window"})
            }

        client_request = await self._create_client_request(request, client_id)
        features = self.behaviour_analyzer.extract_features(client_id)
        features.honey_token_access = self._check_honey_tokens(request, client_id)

        current_entity_scores = self._get_entity_scores(entities)
        current_cumulative_score = max(current_entity_scores.values(), default=0)

        rule_score, reasons = self.behaviour_analyzer.calculate_rule_based_score(features, client_id, request)
        ai_score = self.ai_model.predict_anomaly_score(features)

        if is_real_browser and not client_id.startswith("client:browser_"):
            rule_score *= 0.2
            ai_score *= 0.5
            reasons.append("Real browser detected - applying leniency")

        violation_increment = self._calculate_violation_increment(rule_score, ai_score)
        if violation_increment > 0:
            self.violation_counts[client_id] += 1

        updated_scores = {}
        for entity in entities:
            entity_key = entity["key"]
            updated_score = current_entity_scores.get(entity_key, 0) + violation_increment
            updated_scores[entity_key] = min(updated_score, 100)
            self.entity_scores[entity_key] = updated_scores[entity_key]
            self.entity_last_score_update[entity_key] = datetime.now()

        new_cumulative_score = min(max(updated_scores.values(), default=current_cumulative_score), 100)
        self.cumulative_scores[client_id] = new_cumulative_score
        self.last_request_time[client_id] = datetime.now()

        attack_type = self.behaviour_analyzer.get_attack_classification(client_id)
        primary_entity = self._select_primary_entity(entities, attack_type)
        self.last_scored_client_id = client_id
        self.last_focus_entity_key = primary_entity["key"]

        logger.info(
            "ENTITY SCORING - %s / %s: %s + %s = %s | Rule: %.1f, AI: %.1f",
            client_id,
            primary_entity["display"],
            current_cumulative_score,
            violation_increment,
            new_cumulative_score,
            rule_score,
            ai_score
        )

        current_action = self._get_action_for_client(client_id, new_cumulative_score)
        active_window_action = active_window["action"]
        current_action = self._stronger_action(current_action, active_window_action)

        rate_limit_action = self._check_rate_limit(self._rate_limit_entity_key(context))
        if rate_limit_action != Action.ALLOW and current_action == Action.ALLOW:
            current_action = Action.THROTTLE
            new_cumulative_score = max(new_cumulative_score, 50)
            self.cumulative_scores[client_id] = new_cumulative_score
            reasons.append("Rate limit threshold exceeded")

        if current_action in {Action.THROTTLE, Action.BLOCK} and current_action != active_window_action:
            self._apply_action_window(primary_entity, current_action, new_cumulative_score, attack_type, reasons, context, entities)
        elif new_cumulative_score >= 25 or violation_increment > 0:
            self._upsert_incident_case(
                primary_entity,
                entities,
                current_action,
                new_cumulative_score,
                attack_type,
                reasons,
                context,
                "Suspicious activity correlated across identities"
            )

        mitigation_action = MitigationAction(
            client_id=client_id,
            action=current_action,
            risk_level=self._score_to_risk(new_cumulative_score),
            abuse_score=new_cumulative_score,
            reason="; ".join(reasons),
            timestamp=datetime.now()
        )
        self.client_actions[client_id] = mitigation_action

        if current_action == Action.THROTTLE:
            self.throttled_clients_set.add(client_id)
        elif current_action == Action.BLOCK:
            self.blocked_clients_set.add(client_id)

        self._log_decision(client_request, mitigation_action)

        if 60 <= new_cumulative_score < 75 and not is_real_browser:
            honey_response = self.honey_token_manager.get_honey_token_for_client(
                client_id=client_id,
                client_ip=context["real_ip"],
                user_agent=context["user_agent"],
                attack_type=attack_type
            )
            if honey_response:
                self._upsert_incident_case(
                    primary_entity,
                    entities,
                    Action.THROTTLE,
                    new_cumulative_score,
                    attack_type,
                    reasons + ["Honeytoken response issued to high-risk identity"],
                    context,
                    "Honeytoken issued"
                )
                logger.warning("HONEYTOKEN ISSUED to %s (Score: %s)", client_id, new_cumulative_score)
                return {
                    "type": "honeytoken_response",
                    "content": honey_response,
                    "headers": _cors_headers(
                        **{
                            "X-Honey-Pot": "true",
                            "Content-Type": "application/json",
                            "X-Abuse-Score": str(new_cumulative_score),
                            "X-Attack-Type": attack_type
                        }
                    )
                }

        if current_action == Action.THROTTLE:
            delay = 1.0 if new_cumulative_score >= 60 else 0.5
            await asyncio.sleep(delay)
            logger.info("Throttled %s with %ss delay", client_id, delay)

        if current_action == Action.BLOCK:
            return {
                "allowed": False,
                "action": Action.BLOCK,
                "risk_level": RiskLevel.BLOCKED,
                "message": f"Access blocked - Score: {new_cumulative_score}",
                "headers": _cors_headers(
                    **{
                        "X-Abuse-Score": str(new_cumulative_score),
                        "X-Attack-Type": attack_type,
                        "X-Enforcement": "block"
                    }
                )
            }

        response_headers = _cors_headers(
            **{
                "X-Abuse-Score": str(new_cumulative_score),
                "X-Attack-Type": attack_type,
                "X-Enforcement": current_action.value
            }
        )
        return {
            "allowed": True,
            "action": current_action,
            "risk_level": self._score_to_risk(new_cumulative_score),
            "message": "Request throttled" if current_action == Action.THROTTLE else "Request allowed",
            "headers": response_headers
        }

    def _get_client_id(self, request: Request) -> str:
        client_id = request.headers.get("X-Client-ID")
        if client_id:
            return f"client:{client_id}"

        api_key = request.headers.get("X-API-Key")
        if api_key:
            return f"apikey:{api_key}"

        auth = request.headers.get("Authorization")
        if auth:
            return f"auth:{auth[:20]}"

        client_ip = request.client.host if request.client else "unknown"
        forwarded = request.headers.get("X-Forwarded-For")
        if forwarded:
            client_ip = forwarded.split(",")[0].strip()
        return f"ip:{client_ip}"

    def _handle_honeytoken_login(
        self,
        request: Request,
        context: dict,
        entities: List[dict],
        body: dict
    ) -> Optional[dict]:
        attackers_before = len(self.honey_token_manager.get_caught_attackers())
        for credential in self._extract_login_credentials(body):
            if self.honey_token_manager.check_login_attempt(
                credential=credential,
                request_data={
                    "ip": context["client_ip"],
                    "real_ip": context["real_ip"],
                    "user_agent": context["user_agent"],
                    "endpoint": request.url.path,
                    "headers": dict(request.headers),
                    "body": body
                }
            ):
                attacker_details = None
                attackers = self.honey_token_manager.get_caught_attackers()
                if len(attackers) > attackers_before:
                    attacker_details = attackers[-1]

                for entity in entities:
                    self.entity_scores[entity["key"]] = 100
                    self.entity_last_score_update[entity["key"]] = datetime.now()

                primary_entity = self._select_primary_entity(entities, "credential_stuffing")
                self.last_scored_client_id = context["client_id"]
                self.last_focus_entity_key = primary_entity["key"]
                self.cumulative_scores[context["client_id"]] = 100
                self.last_request_time[context["client_id"]] = datetime.now()
                self.blocked_clients_set.add(context["client_id"])

                reasons = ["Honeytoken credentials replayed by attacker", "Credential reuse confirmed as malicious"]
                self._apply_action_window(primary_entity, Action.BLOCK, 100, "credential_stuffing", reasons, context, entities)
                self._upsert_incident_case(
                    primary_entity,
                    entities,
                    Action.BLOCK,
                    100,
                    "credential_stuffing",
                    reasons,
                    context,
                    "Honeytoken credential replay detected",
                    honeytoken_details=attacker_details
                )

                login_request = ClientRequest(
                    client_id=context["client_id"],
                    endpoint=request.url.path,
                    method=request.method,
                    user_agent=context["user_agent"],
                    auth_token=request.headers.get("Authorization"),
                    query_params=dict(request.query_params),
                    request_size=len(json.dumps(body).encode("utf-8")),
                    session_id=request.headers.get("X-Session-ID")
                )
                self.behaviour_analyzer.add_request(login_request, 403)
                return {
                    "allowed": False,
                    "action": Action.BLOCK,
                    "risk_level": RiskLevel.BLOCKED,
                    "message": "Honeytoken credentials detected",
                    "headers": _cors_headers(
                        **{
                            "X-Honey-Pot": "triggered",
                            "X-Abuse-Score": "100"
                        }
                    )
                }
        return None

    def setup_middleware(self):
        @self.app.middleware("http")
        async def gateway_middleware(request: Request, call_next):
            start_time = time.time()
            result = await self.process_request(request)

            if request.method == "OPTIONS":
                return JSONResponse(status_code=200, content={}, headers=dict(result.get("headers", {})))

            if isinstance(result, dict) and result.get("type") == "honeytoken_response":
                return JSONResponse(status_code=200, content=result["content"], headers=result["headers"])

            if isinstance(result, dict) and result.get("content") is not None:
                return JSONResponse(
                    status_code=result.get("status_code", 200),
                    content=result["content"],
                    headers=dict(result.get("headers", {}))
                )

            if not result.get("allowed", False):
                return JSONResponse(
                    status_code=429 if result.get("action") == Action.THROTTLE else 403,
                    content={
                        "error": result.get("message", "Access denied"),
                        "action": result.get("action"),
                        "risk_level": result.get("risk_level")
                    },
                    headers=dict(result.get("headers", {}))
                )

            try:
                response = await call_next(request)
                await self.log_response(request, response, start_time)
                response.headers.update(result.get("headers", {}))
                return response
            except Exception as exc:
                logger.error("Backend API error: %s", exc)
                return JSONResponse(
                    status_code=500,
                    content={"error": "Internal server error"},
                    headers=_cors_headers()
                )

    async def process_request(self, request: Request):
        if request.method == "OPTIONS":
            return {
                "allowed": True,
                "action": Action.ALLOW,
                "risk_level": RiskLevel.LOW,
                "message": "CORS preflight",
                "headers": _cors_headers(
                    **{
                        "Access-Control-Allow-Methods": "GET, POST, PUT, DELETE, OPTIONS",
                        "Access-Control-Allow-Headers": (
                            "X-Client-ID, Content-Type, X-API-Key, Authorization, X-Session-ID, "
                            "X-Forwarded-For, X-Timezone, X-User-ID, X-Username, X-User-Email"
                        ),
                        "Access-Control-Max-Age": "3600"
                    }
                )
            }

        self.total_requests += 1
        client_id = self._get_client_id(request)

        body = None
        if request.url.path == "/api/login" and request.method == "POST":
            try:
                body = await request.json()
            except Exception:
                body = {}

        context = self._build_request_context(request, client_id, body=body)
        entities = self._build_identity_entities(context)

        if request.url.path == "/api/login" and request.method == "POST" and isinstance(body, dict):
            honeytoken_result = self._handle_honeytoken_login(request, context, entities, body)
            if honeytoken_result:
                return honeytoken_result

        if client_id.startswith("client:browser_") or self.is_browser_whitelisted(client_id):
            return {
                "allowed": True,
                "action": Action.ALLOW,
                "risk_level": RiskLevel.LOW,
                "message": "Browser - all checks bypassed",
                "headers": _cors_headers(
                    **{
                        "X-Whitelisted": "true",
                        "X-Abuse-Score": "0"
                    }
                )
            }

        is_real_browser = self.is_browser_request(request)
        result = await self._evaluate_request_security(request, client_id, context, is_real_browser)

        if request.url.path == "/api/login" and request.method == "POST":
            if not result.get("allowed", False) or result.get("type") == "honeytoken_response":
                return result

            login_request = ClientRequest(
                client_id=client_id,
                endpoint=request.url.path,
                method=request.method,
                user_agent=context["user_agent"],
                auth_token=request.headers.get("Authorization"),
                query_params=dict(request.query_params),
                request_size=len(json.dumps(body or {}).encode("utf-8")),
                session_id=request.headers.get("X-Session-ID")
            )

            try:
                backend_url = f"{self.backend_api_url}{request.url.path}"
                response = requests.post(
                    backend_url,
                    json=body,
                    headers={k: v for k, v in request.headers.items() if k not in ["host", "content-length"]},
                    timeout=10
                )
                self.behaviour_analyzer.add_request(login_request, response.status_code)
                try:
                    content = response.json() if response.text else {}
                except ValueError:
                    content = {"raw": response.text}
                return {
                    "allowed": True,
                    "action": result.get("action", Action.ALLOW),
                    "risk_level": result.get("risk_level", RiskLevel.LOW),
                    "content": content,
                    "status_code": response.status_code,
                    "headers": result.get("headers", _cors_headers())
                }
            except Exception as exc:
                logger.error("Login error: %s", exc)
                self.behaviour_analyzer.add_request(login_request, 500)
                return {
                    "allowed": False,
                    "action": Action.BLOCK,
                    "risk_level": RiskLevel.MEDIUM,
                    "message": "Login error",
                    "headers": _cors_headers()
                }

        return result

    async def log_response(self, request: Request, response: Response, start_time: float):
        client_id = self._get_client_id(request)
        client_request = await self._create_client_request(request, client_id)
        self.behaviour_analyzer.add_request(client_request, response.status_code)
        duration = time.time() - start_time
        logger.debug(
            "Request completed: %s %s Status: %s Duration: %.3fs",
            request.method,
            request.url.path,
            response.status_code,
            duration
        )

    def _entity_type_payload(self, entity_type: str, limit: int) -> List[dict]:
        entries = []
        for entity_key, profile in self.entity_profiles.items():
            if profile.get("type") != entity_type:
                continue
            action, until = self._current_entity_action(entity_key)
            entries.append({
                "entity_key": entity_key,
                "display": profile.get("display"),
                "score": self._get_entity_score(entity_key),
                "risk_level": self._score_to_risk(self._get_entity_score(entity_key)).value,
                "current_action": action.value,
                "until": until.isoformat() if until else None,
                "request_count": self.entity_request_totals.get(entity_key, 0),
                "related_entities": len(self.entity_relationships.get(entity_key, set())),
                "offense_count": self.entity_enforcement[entity_key].get("offense_count", 0),
                "last_seen": profile.get("last_seen")
            })

        entries.sort(key=lambda item: (-item["score"], -item["request_count"], item["display"] or ""))
        return entries[:limit]

    def get_entity_stats(self, limit: int = 10) -> dict:
        token_snapshot = self.behaviour_analyzer.get_token_usage_snapshot(limit)
        session_snapshot = self.behaviour_analyzer.get_session_usage_snapshot(limit)
        return {
            "generated_at": datetime.now().isoformat(),
            "limit": limit,
            "by_type": {
                "ip": self._entity_type_payload("ip", limit),
                "account": self._entity_type_payload("account", limit),
                "session": self._entity_type_payload("session", limit),
                "token": self._entity_type_payload("token", limit),
                "device": self._entity_type_payload("device", limit),
                "client": self._entity_type_payload("client", limit)
            },
            "token_usage": token_snapshot,
            "session_usage": session_snapshot
        }

    def _incident_count_by_status(self) -> dict:
        counts = defaultdict(int)
        for case in self.incident_cases:
            counts[case.get("status", "open")] += 1
        return dict(counts)

    def get_incidents(self, status: str = "all", limit: int = 25) -> dict:
        cases = sorted(self.incident_cases, key=lambda case: case.get("updated_at", ""), reverse=True)
        if status != "all":
            cases = [case for case in cases if case.get("status") == status]
        return {
            "count": len(cases[:limit]),
            "total": len(cases),
            "status_breakdown": self._incident_count_by_status(),
            "cases": cases[:limit]
        }

    def export_incident_report(self) -> dict:
        entity_stats = self.get_entity_stats(limit=5)
        return {
            "generated_at": datetime.now().isoformat(),
            "summary": {
                "total_cases": len(self.incident_cases),
                "open_cases": sum(1 for case in self.incident_cases if case.get("status") == "open"),
                "monitoring_cases": sum(1 for case in self.incident_cases if case.get("status") == "monitoring"),
                "blocked_clients": len(self.blocked_clients_set),
                "throttled_clients": len(self.throttled_clients_set),
                "honeytoken_captures": len(self.honey_token_manager.get_caught_attackers())
            },
            "top_entities": entity_stats["by_type"],
            "token_usage": entity_stats["token_usage"],
            "session_usage": entity_stats["session_usage"],
            "cases": sorted(self.incident_cases, key=lambda case: case.get("updated_at", ""), reverse=True)
        }

    def get_security_events(self, limit: int = 50) -> dict:
        return {
            "count": min(limit, len(self.security_events)),
            "events": list(self.security_events)[:limit]
        }

    def get_stats(self) -> dict:
        try:
            honey_tokens_accessed = len(self.honey_token_manager.get_accessed_tokens())
        except AttributeError:
            honey_tokens_accessed = 0

        analyzer_stats = self.behaviour_analyzer.get_stats_summary()

        model_samples = 0
        try:
            training_data_path = "models/training_data.pkl"
            if os.path.exists(training_data_path):
                with open(training_data_path, "rb") as file_obj:
                    data = pickle.load(file_obj)
                    model_samples = len(data)
        except Exception as exc:
            logger.error("Failed to load training data: %s", exc)

        if model_samples == 0 and hasattr(self.ai_model, "training_data"):
            model_samples = len(self.ai_model.training_data)

        focus_client_id = self.last_scored_client_id
        focus_entity_key = self.last_focus_entity_key
        focused_score = self._get_entity_score(focus_entity_key) if focus_entity_key else 0
        focused_risk = self._score_to_risk(focused_score).value
        focused_action = self._current_entity_action(focus_entity_key)[0] if focus_entity_key else Action.ALLOW
        active_clients = sum(1 for profile in self.entity_profiles.values() if profile.get("type") == "client")
        active_block_windows = sum(1 for key in self.entity_profiles if self._current_entity_action(key)[0] == Action.BLOCK)
        active_throttle_windows = sum(1 for key in self.entity_profiles if self._current_entity_action(key)[0] == Action.THROTTLE)

        return {
            "active_clients": active_clients,
            "blocked_clients": len(self.blocked_clients_set),
            "throttled_clients": len(self.throttled_clients_set),
            "active_block_windows": active_block_windows,
            "active_throttle_windows": active_throttle_windows,
            "total_requests": self.total_requests,
            "uptime_seconds": time.time() - self.start_time,
            "current_abuse_score": focused_score,
            "current_risk_level": focused_risk,
            "current_client_id": focus_client_id or "browser_probe",
            "current_primary_entity": focus_entity_key or "client::browser_probe",
            "current_throttle_delay": "blocked" if focused_action == Action.BLOCK else self._throttle_delay_for_score(focused_score),
            "honey_tokens_accessed": honey_tokens_accessed,
            "ai_model_trained": self.ai_model.is_trained,
            "model_samples": model_samples,
            "whitelisted_clients": len(self.whitelisted_clients),
            "clients_with_baseline": analyzer_stats.get("clients_with_baseline", 0),
            "distributed_attack_endpoints": analyzer_stats.get("distributed_attack_endpoints", 0),
            "low_and_slow_clients": analyzer_stats.get("low_and_slow_clients", 0),
            "token_reuse_anomalies": analyzer_stats.get("token_reuse_anomalies", 0),
            "session_reuse_anomalies": analyzer_stats.get("session_reuse_anomalies", 0),
            "trusted_browsers": len(self.trusted_browser_sessions),
            "tracked_ips": len(self._entity_type_payload("ip", 10_000)),
            "tracked_accounts": len(self._entity_type_payload("account", 10_000)),
            "tracked_sessions": len(self._entity_type_payload("session", 10_000)),
            "tracked_tokens": len(self._entity_type_payload("token", 10_000)),
            "tracked_devices": len(self._entity_type_payload("device", 10_000)),
            "open_incidents": sum(1 for case in self.incident_cases if case.get("status") == "open"),
            "monitoring_cases": sum(1 for case in self.incident_cases if case.get("status") == "monitoring"),
            "last_alert": self.last_alert,
            "top_entity_scores": {
                "ip": self._entity_type_payload("ip", 3),
                "account": self._entity_type_payload("account", 3),
                "session": self._entity_type_payload("session", 3),
                "token": self._entity_type_payload("token", 3),
                "device": self._entity_type_payload("device", 3),
                "client": self._entity_type_payload("client", 3)
            }
        }

    def get_attackers(self) -> dict:
        try:
            attackers = self.honey_token_manager.get_caught_attackers()
            return {"attackers": attackers, "count": len(attackers)}
        except Exception as exc:
            logger.error("Failed to get attackers: %s", exc)
            return {"attackers": [], "count": 0}
