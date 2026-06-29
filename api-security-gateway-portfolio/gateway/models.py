from pydantic import BaseModel, Field
from typing import Optional, Dict, Any, List
from datetime import datetime
from enum import Enum

class RiskLevel(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    BLOCKED = "blocked"

class Action(str, Enum):
    ALLOW = "allow"
    THROTTLE = "throttle"
    BLOCK = "block"

class AttackType(str, Enum):
    """7 Attack types supported by the system"""
    NORMAL = "normal"
    ENUMERATION = "enumeration"
    CREDENTIAL_STUFFING = "credential_stuffing"
    WEB_SCRAPING = "scraping"
    FLOODING = "flooding"
    AUTOMATION = "automation"
    TOKEN_ABUSE = "token_abuse"
    SESSION_HIJACK = "session_hijack"
    LOW_AND_SLOW = "low_and_slow"
    DISTRIBUTED = "distributed"

class ClientRequest(BaseModel):
    client_id: str = Field(..., description="Client IP or API key")
    endpoint: str
    method: str
    timestamp: datetime = Field(default_factory=datetime.now)
    user_agent: Optional[str] = None
    auth_token: Optional[str] = None
    query_params: Optional[Dict[str, str]] = {}
    request_size: int = 0
    session_id: Optional[str] = None  # NEW: For session hijacking detection
    
class ClientProfile(BaseModel):
    client_id: str
    first_seen: datetime
    last_seen: datetime
    total_requests: int = 0
    abuse_score: int = 0
    risk_level: RiskLevel = RiskLevel.LOW
    action: Action = Action.ALLOW
    behavioral_features: Dict[str, float] = {}
    attack_type: AttackType = AttackType.NORMAL  # NEW: Track detected attack type
    is_whitelisted: bool = False  # NEW: Whitelist status
    
class BehavioralFeatures(BaseModel):
    # Core features (keep existing)
    request_frequency: float  # requests per minute
    endpoint_diversity: float  # unique endpoints / total requests
    error_rate: float  # 4xx/5xx responses / total requests
    time_of_day: int  # hour of day (0-23)
    day_of_week: int  # 0-6
    burst_score: float  # sudden spike indicator (std dev of intervals)
    sequential_access_pattern: float  # pattern of accessing endpoints sequentially
    login_attempt_rate: float  # login attempts per minute
    data_access_rate: float  # data-intensive requests per minute
    honey_token_access: bool = False  # accessed honey token?
    
    # NEW: Advanced features for 7 attack types
    request_velocity: float = 0.0  # requests per second (for flooding detection)
    timing_variance: float = 0.0  # variance in request timing (for automation detection)
    token_reuse_count: int = 0  # number of times token reused (for token abuse)
    unique_ips_per_session: int = 0  # IPs per session (for session hijacking)
    baseline_deviation: float = 0.0  # deviation from user baseline (for low & slow)
    error_success_ratio: float = 0.0  # errors / successes (for enumeration)
    
    # Feature flags for attack detection
    is_enumeration_suspect: bool = False
    is_credential_stuffing_suspect: bool = False
    is_scraping_suspect: bool = False
    is_flooding_suspect: bool = False
    is_automation_suspect: bool = False
    is_token_abuse_suspect: bool = False
    is_session_hijack_suspect: bool = False
    is_low_and_slow_suspect: bool = False
    
    class Config:
        # Allow extra fields for flexibility
        extra = "allow"
    
class AbuseScore(BaseModel):
    client_id: str
    total_score: int
    rule_based_score: int
    ai_anomaly_score: float
    contributing_factors: List[str]
    detected_attack_types: List[str] = Field(default_factory=list)  # NEW: Which attacks detected
    timestamp: datetime
    
class MitigationAction(BaseModel):
    client_id: str
    action: Action
    risk_level: RiskLevel
    abuse_score: int
    reason: str
    attack_type: AttackType = AttackType.NORMAL  # NEW: Type of attack detected
    timestamp: datetime
    
class GatewayResponse(BaseModel):
    allowed: bool
    action: Action
    risk_level: RiskLevel
    message: str
    headers: Dict[str, str] = Field(default_factory=dict)
    attack_type: Optional[AttackType] = None  # NEW: Attack type in response
    
# NEW: Attacker Fingerprint Model
class AttackerFingerprint(BaseModel):
    """Complete fingerprint of an attacker caught by honeypot"""
    # When caught
    caught_at: datetime
    caught_timestamp: float
    
    # Honeytoken details
    honeytoken: str
    token_username: str
    token_email: str
    token_id: int
    
    # Issuance details
    issued_to: str
    issued_at: Optional[datetime]
    issued_ip: str
    attack_type: str
    
    # Attacker network details
    attacker_ip: str
    attacker_real_ip: str
    attacker_forwarded_for: Optional[str]
    attacker_is_proxy: bool
    attacker_is_vpn: bool
    
    # GeoIP location
    attacker_country: Optional[str]
    attacker_country_code: Optional[str]
    attacker_city: Optional[str]
    attacker_latitude: Optional[float]
    attacker_longitude: Optional[float]
    attacker_timezone: Optional[str]
    attacker_postal_code: Optional[str]
    
    # Device fingerprinting
    attacker_user_agent: str
    attacker_os: str
    attacker_os_version: str
    attacker_browser: str
    attacker_browser_version: str
    attacker_device_type: str
    attacker_is_mobile: bool
    attacker_is_tablet: bool
    attacker_is_desktop: bool
    attacker_is_bot: bool
    
    # Attack details
    attacker_endpoint: str
    attacker_timestamp: datetime
    attacker_timestamp_unix: float
    
    # Request headers
    attacker_headers: Dict[str, Optional[str]] = Field(default_factory=dict)

# NEW: Security Statistics Model
class SecurityStats(BaseModel):
    """Comprehensive security statistics"""
    total_clients: int = 0
    blocked_clients: int = 0
    throttled_clients: int = 0
    whitelisted_clients: int = 0
    
    # Attack statistics
    total_attacks_detected: int = 0
    attacks_by_type: Dict[str, int] = Field(default_factory=dict)
    
    # Honeypot statistics
    honeytokens_issued: int = 0
    honeytokens_used: int = 0
    attackers_caught: int = 0
    
    # AI statistics
    ai_model_trained: bool = False
    ai_training_samples: int = 0
    
    # Timestamp
    timestamp: datetime = Field(default_factory=datetime.now)

# NEW: Attack Detection Result Model
class AttackDetectionResult(BaseModel):
    """Result of attack detection analysis"""
    is_attack: bool
    attack_type: AttackType
    confidence: float  # 0-100
    score_contribution: int
    evidence: List[str]
    
# NEW: Rate Limit Info Model
class RateLimitInfo(BaseModel):
    """Rate limiting information"""
    limit: int
    remaining: int
    reset: int  # seconds until reset
    window: int  # window size in seconds

# Helper function to convert score to risk level
def score_to_risk_level(
    score: int,
    watch_threshold: int = 25,
    throttle_threshold: int = 50,
    block_threshold: int = 75
) -> RiskLevel:
    """Convert abuse score to risk level"""
    if score >= block_threshold:
        return RiskLevel.BLOCKED
    elif score >= throttle_threshold:
        return RiskLevel.HIGH
    elif score >= watch_threshold:
        return RiskLevel.MEDIUM
    else:
        return RiskLevel.LOW

# Helper function to get attack icon
def get_attack_icon(attack_type: str) -> str:
    """Get emoji icon for attack type"""
    icons = {
        "enumeration": "🔢",
        "credential_stuffing": "🔐",
        "web_scraping": "📊",
        "flooding": "💧",
        "automation": "🤖",
        "token_abuse": "🔑",
        "session_hijack": "👤",
        "low_and_slow": "🐢",
        "distributed": "🌐",
        "normal": "✅"
    }
    return icons.get(attack_type.lower(), "🎯")

# Helper function to get attack description
def get_attack_description(attack_type: str) -> str:
    """Get description of attack type"""
    descriptions = {
        "enumeration": "Sequential ID guessing to discover resources",
        "credential_stuffing": "Using stolen credentials to gain access",
        "web_scraping": "Automated extraction of data from endpoints",
        "flooding": "Volumetric attack overwhelming the API",
        "automation": "Bot-like perfectly timed requests",
        "token_abuse": "Reusing authentication tokens across IPs",
        "session_hijack": "Same session ID from multiple locations",
        "low_and_slow": "Subtle attack evading short-term detection",
        "distributed": "Coordinated attack from multiple IPs"
    }
    return descriptions.get(attack_type.lower(), "Unknown attack type")
