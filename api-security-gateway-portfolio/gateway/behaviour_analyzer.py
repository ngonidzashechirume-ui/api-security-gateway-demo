import time
from collections import defaultdict, deque
from datetime import datetime, timedelta
from typing import Dict, List, Tuple, Optional
import numpy as np
from models import ClientRequest, BehavioralFeatures, RiskLevel
import logging
import re

logger = logging.getLogger(__name__)

class BehaviourAnalyzer:
    def __init__(self, window_size: int = 300):  # 5 minute window
        self.window_size = window_size
        self.client_requests: Dict[str, deque] = defaultdict(
            lambda: deque(maxlen=1000)
        )
        self.client_errors: Dict[str, deque] = defaultdict(
            lambda: deque(maxlen=100)
        )
        self.client_endpoints: Dict[str, Dict[str, int]] = defaultdict(
            lambda: defaultdict(int)
        )
        self.client_sessions: Dict[str, List[datetime]] = defaultdict(list)
        
        # LONG-TERM MEMORY (for low-and-slow detection)
        self.client_long_term: Dict[str, deque] = defaultdict(
            lambda: deque(maxlen=10000)  # Store more history (24h+)
        )
        self.client_daily_avg: Dict[str, float] = {}  # Requests per hour average
        self.client_hourly_avg: Dict[str, float] = {}  # Current hour average
        self.client_behavior_baseline: Dict[str, Dict] = {}  # User profile baseline
        
        # GLOBAL TRACKING (for distributed attack detection)
        self.global_endpoint_access: Dict[str, List[tuple]] = defaultdict(list)  # endpoint -> [(client_id, timestamp)]
        self.global_ip_requests: Dict[str, List[datetime]] = defaultdict(list)  # Track IP distribution
        
        # SEQUENCE TRACKING (for abnormal patterns)
        self.client_sequences: Dict[str, deque] = defaultdict(lambda: deque(maxlen=10))
        self.client_normal_patterns: Dict[str, List[str]] = defaultdict(list)  # Learned normal patterns
        
        # Honeytoken-specific tracking
        self.honeytoken_attempts: Dict[str, List[datetime]] = defaultdict(list)
        self.attack_classification: Dict[str, str] = {}  # Track attack type for each client
        
        # ========== NEW: TOKEN ABUSE TRACKING ==========
        self.token_usage: Dict[str, dict] = defaultdict(
            lambda: {
                'count': 0,
                'first_seen': None,
                'last_seen': None,
                'clients': set(),
                'ips': set()
            }
        )
        
        # ========== NEW: SESSION TRACKING ==========
        self.session_ips: Dict[str, set] = defaultdict(set)
        self.session_ua: Dict[str, set] = defaultdict(set)
        self.session_last_seen: Dict[str, datetime] = {}
        
        # ========== NEW: REQUEST VELOCITY TRACKING ==========
        self.request_velocity: Dict[str, deque] = defaultdict(lambda: deque(maxlen=100))
        
    def add_request(self, request: ClientRequest, status_code: int = 200):
        """Add a request to the client's history - ENHANCED VERSION with ALL attack detection"""
        client_id = request.client_id
        timestamp = request.timestamp if hasattr(request, 'timestamp') else datetime.now()
        
        # Add to short-term requests deque
        self.client_requests[client_id].append({
            'timestamp': timestamp,
            'endpoint': request.endpoint,
            'method': request.method
        })
        
        # Add to LONG-TERM storage (for baseline learning)
        self.client_long_term[client_id].append({
            'timestamp': timestamp,
            'endpoint': request.endpoint,
            'method': request.method
        })
        
        # Track endpoint access
        self.client_endpoints[client_id][request.endpoint] += 1
        
        # Track request velocity (for flooding detection)
        self.request_velocity[client_id].append(timestamp)
        
        # Track errors
        if 400 <= status_code < 600:
            self.client_errors[client_id].append({
                'timestamp': timestamp,
                'status_code': status_code,
                'endpoint': request.endpoint
            })
        
        # Track request sequences for pattern detection
        self.client_sequences[client_id].append(request.endpoint)
        
        # Track sessions (requests within 30 minutes)
        self._update_sessions(client_id, timestamp)
        
        # Update long-term baselines
        self._update_long_term_baselines(client_id)
        
        # Track global patterns (for distributed attack detection)
        self._track_global_patterns(request.endpoint, client_id, timestamp)
        
        # Detect attack pattern based on request behavior (ALL 7 ATTACK TYPES)
        self._classify_attack_pattern(client_id)
        
        # Learn normal patterns for this user
        self._learn_normal_patterns(client_id)
        
    def _update_sessions(self, client_id: str, timestamp: datetime):
        """Update session tracking"""
        sessions = self.client_sessions[client_id]
        sessions.append(timestamp)
        
        # Keep only last 24 hours
        cutoff = datetime.now() - timedelta(hours=24)
        self.client_sessions[client_id] = [t for t in sessions if t > cutoff]
    
    def _update_long_term_baselines(self, client_id: str):
        """Update long-term behavioral baselines for low-and-slow detection"""
        long_term = list(self.client_long_term[client_id])
        if len(long_term) < 10:
            return
        
        now = datetime.now()
        
        # Calculate 24-hour average request rate
        one_day_ago = now - timedelta(hours=24)
        last_24h = [r for r in long_term if r['timestamp'] > one_day_ago]
        if len(last_24h) > 0:
            self.client_daily_avg[client_id] = len(last_24h) / 24  # requests per hour
        
        # Calculate 1-hour average
        one_hour_ago = now - timedelta(hours=1)
        last_hour = [r for r in long_term if r['timestamp'] > one_hour_ago]
        if len(last_hour) > 0:
            self.client_hourly_avg[client_id] = len(last_hour)
        
        # Build behavior baseline (endpoint preferences)
        endpoint_counts = defaultdict(int)
        for req in long_term[-500:]:  # Last 500 requests as baseline
            endpoint_counts[req['endpoint']] += 1
        
        total = sum(endpoint_counts.values())
        if total > 0:
            self.client_behavior_baseline[client_id] = {
                'endpoint_distribution': {ep: count/total for ep, count in endpoint_counts.items()},
                'total_requests': total,
                'last_updated': now
            }
    
    def _track_global_patterns(self, endpoint: str, client_id: str, timestamp: datetime):
        """Track global access patterns to detect distributed attacks"""
        # Track endpoint access globally
        self.global_endpoint_access[endpoint].append((client_id, timestamp))
        
        # Clean old entries (keep last hour)
        one_hour_ago = datetime.now() - timedelta(hours=1)
        self.global_endpoint_access[endpoint] = [
            (c, t) for c, t in self.global_endpoint_access[endpoint] 
            if t > one_hour_ago
        ]
        
        # Extract IP from client_id for IP-based tracking
        if client_id.startswith("ip:"):
            ip = client_id[3:]
            self.global_ip_requests[ip].append(timestamp)
            # Keep only last hour
            self.global_ip_requests[ip] = [t for t in self.global_ip_requests[ip] if t > one_hour_ago]
    
    def _learn_normal_patterns(self, client_id: str):
        """Learn normal request sequences for this user"""
        sequence = list(self.client_sequences[client_id])
        if len(sequence) < 20:
            return
        
        # Learn common 3-step patterns
        patterns = []
        for i in range(len(sequence) - 2):
            pattern = tuple(sequence[i:i+3])
            patterns.append(pattern)
        
        # Keep most common patterns as "normal"
        from collections import Counter
        pattern_counts = Counter(patterns)
        common_patterns = [p for p, c in pattern_counts.items() if c > 2]
        
        if len(common_patterns) > 0:
            self.client_normal_patterns[client_id] = common_patterns[:10]  # Keep top 10
    
    def get_deviation_from_baseline(self, client_id: str, current_rate: float) -> float:
        """Calculate how much current behavior deviates from baseline (for low-and-slow)"""
        baseline = self.client_daily_avg.get(client_id, current_rate)
        if baseline == 0:
            return 1.0
        return current_rate / baseline
    
    def get_unique_clients_per_endpoint(self, endpoint: str) -> int:
        """Get number of unique clients accessing an endpoint in last hour"""
        return len(set(c for c, _ in self.global_endpoint_access.get(endpoint, [])))
    
    def is_distributed_attack(self, endpoint: str) -> bool:
        """Detect if multiple clients are attacking the same endpoint"""
        accesses = self.global_endpoint_access.get(endpoint, [])
        unique_clients = len(set(c for c, _ in accesses))
        total_requests = len(accesses)
        
        # Suspicious: Many clients, few requests each (coordinated attack)
        if unique_clients > 10 and total_requests / unique_clients < 5:
            return True
        
        # Also check if same endpoint is being hit by many different IPs rapidly
        if unique_clients > 20 and total_requests < 100:
            return True
            
        return False
    
    def detect_abnormal_sequence(self, client_id: str) -> float:
        """Detect if client is exhibiting abnormal request sequences"""
        sequence = list(self.client_sequences[client_id])
        if len(sequence) < 5:
            return 0
        
        # Check for repetition (same endpoint repeatedly)
        unique_in_last_5 = len(set(sequence[-5:]))
        if unique_in_last_5 == 1:  # All same endpoint
            return 0.8  # High suspicion
        
        # Check for login loop (repeated login attempts)
        login_sequence = [e for e in sequence[-10:] if 'login' in e.lower()]
        if len(login_sequence) > 5:
            return 0.9  # Very suspicious
        
        # Check if sequence deviates from learned normal patterns
        if client_id in self.client_normal_patterns and len(sequence) >= 3:
            recent_pattern = tuple(sequence[-3:])
            if recent_pattern not in self.client_normal_patterns[client_id]:
                # Unusual pattern, but not necessarily malicious
                return 0.3
        
        return 0
    
    # ========== DETECTION METHODS FOR ALL 7 ATTACKS ==========
    
    def detect_enumeration(self, client_id: str) -> Tuple[bool, float, str]:
        """
        2.4.1 Enumeration and Resource Probing
        Detects sequential ID guessing based on sequential pattern and error ratio
        """
        recent_requests = list(self.client_requests[client_id])[-50:]
        if len(recent_requests) < 10:
            return False, 0, ""
        
        # Get sequential pattern score
        sequential_score = self._calculate_sequential_pattern(client_id)
        
        # Calculate Error-to-Success Ratio
        errors = len(self.client_errors.get(client_id, []))
        successes = len(recent_requests) - errors
        error_ratio = errors / max(successes, 1)
        
        if sequential_score > 0.15 or error_ratio > 0.3:
            return True, sequential_score, f"sequential={sequential_score:.2f}, error_ratio={error_ratio:.2f}"
        
        return False, 0, ""
    
    def detect_credential_stuffing(self, client_id: str) -> Tuple[bool, float, str]:
        """
        2.4.2 Credential Stuffing and Brute Force
        Detects high-velocity traffic on authentication endpoints
        """
        recent_requests = list(self.client_requests[client_id])[-30:]
        
        # Count login attempts
        login_attempts = [r for r in recent_requests if 'login' in r['endpoint'].lower() or 'auth' in r['endpoint'].lower()]
        login_attempt_rate = len(login_attempts) / 5  # per minute
        
        if login_attempt_rate > 2:
            return True, login_attempt_rate, f"{len(login_attempts)} attempts in last 30 requests"
        
        return False, 0, ""
    
    def detect_web_scraping(self, client_id: str) -> Tuple[bool, float, str]:
        """
        2.4.3 Web Scraping and Unauthorized Data Extraction
        Detects low endpoint diversity with high request volume
        """
        recent_requests = list(self.client_requests[client_id])[-100:]
        if len(recent_requests) < 20:
            return False, 0, ""
        
        unique_endpoints = len(set(r['endpoint'] for r in recent_requests))
        endpoint_diversity = unique_endpoints / len(recent_requests)
        
        if endpoint_diversity < 0.2 and len(recent_requests) > 50:
            return True, endpoint_diversity, f"diversity={endpoint_diversity:.2f}"
        
        return False, 0, ""
    
    def detect_flooding(self, client_id: str) -> Tuple[bool, float, str]:
        """
        2.4.4 Volumetric Flooding and DDoS
        Detects sustained massive request rates
        """
        velocity_list = list(self.request_velocity[client_id])
        if len(velocity_list) < 20:
            return False, 0, ""
        
        # Calculate requests per second
        timestamps = [t.timestamp() for t in velocity_list]
        time_span = timestamps[-1] - timestamps[0] if len(timestamps) > 1 else 1
        rps = len(velocity_list) / max(time_span, 1)
        
        if rps > 5:  # More than 5 requests per second
            return True, rps, f"{rps:.1f} requests/second"
        
        return False, 0, ""
    
    def detect_token_abuse(
        self,
        client_id: str,
        auth_token: str = None,
        source_ip: str = None
    ) -> Tuple[bool, str]:
        """
        2.4.5 Token Abuse and Hijacking
        Detects token reuse across different IPs/devices
        """
        if not auth_token or auth_token == "":
            return False, ""
        
        token_key = auth_token[:50]
        usage = self.token_usage[token_key]
        usage['count'] += 1
        if not usage['first_seen']:
            usage['first_seen'] = datetime.now()
        
        # Extract IP from client_id
        client_ip = source_ip or client_id.replace("client:", "").replace("ip:", "")
        usage['ips'].add(client_ip)
        usage['clients'].add(client_id)
        usage['last_seen'] = datetime.now()
        
        # Token reused across multiple IPs = abuse
        if len(usage['ips']) > 2:
            return True, f"used from {len(usage['ips'])} different IPs"
        
        # Excessive token usage
        if usage['count'] > 100:
            return True, f"used {usage['count']} times"
        
        return False, ""
    
    def detect_automation(self, client_id: str) -> Tuple[bool, float, str]:
        """
        2.4.6 Automation and Bot Navigation
        Detects perfectly timed requests (low timing variance)
        """
        recent_requests = list(self.client_requests[client_id])[-20:]
        if len(recent_requests) < 10:
            return False, 0, ""
        
        timestamps = [r['timestamp'].timestamp() for r in recent_requests]
        if len(timestamps) > 1:
            intervals = np.diff(timestamps)
            interval_std = np.std(intervals) if len(intervals) > 0 else 1
            
            if interval_std < 0.05:  # 50ms variance threshold
                return True, interval_std, f"timing variance={interval_std:.4f}s"
        
        return False, 0, ""
    
    def detect_session_hijacking(
        self,
        client_id: str,
        session_id: str = None,
        source_ip: str = None,
        user_agent: str = None
    ) -> Tuple[bool, str]:
        """
        2.4.7 Session Hijacking
        Detects same session ID from different IPs
        """
        if not session_id or session_id == "":
            return False, ""
        
        client_ip = source_ip or client_id.replace("client:", "").replace("ip:", "")
        
        self.session_ips[session_id].add(client_ip)
        if user_agent:
            self.session_ua[session_id].add(user_agent)
        self.session_last_seen[session_id] = datetime.now()
        
        if len(self.session_ips[session_id]) > 1:
            ua_count = len(self.session_ua.get(session_id, set()))
            return True, f"session used from {len(self.session_ips[session_id])} different IPs and {ua_count} user-agents"
        
        return False, ""
    
    def _classify_attack_pattern(self, client_id: str):
        """Classify the type of attack pattern a client is exhibiting (ALL 7 TYPES)"""
        recent_requests = list(self.client_requests[client_id])[-30:]
        
        if len(recent_requests) < 5:
            return
        
        # Check enumeration (sequential IDs)
        is_enum, _, _ = self.detect_enumeration(client_id)
        if is_enum:
            self.attack_classification[client_id] = "enumeration"
            return
        
        # Check credential stuffing
        is_cred, _, _ = self.detect_credential_stuffing(client_id)
        if is_cred:
            self.attack_classification[client_id] = "credential_stuffing"
            return
        
        # Check scraping pattern
        endpoint_counts = defaultdict(int)
        for req in recent_requests:
            endpoint_counts[req['endpoint']] += 1
        
        if max(endpoint_counts.values()) > 10:
            self.attack_classification[client_id] = "scraping"
            return
        
        # Check flooding
        is_flood, _, _ = self.detect_flooding(client_id)
        if is_flood:
            self.attack_classification[client_id] = "flooding"
            return
        
        # Check automation
        is_auto, _, _ = self.detect_automation(client_id)
        if is_auto:
            self.attack_classification[client_id] = "automation"
            return
        
        # Check low-and-slow (deviation from baseline)
        if client_id in self.client_daily_avg:
            current_rate = len([r for r in recent_requests[-10:]]) / 10 * 60  # per minute
            deviation = self.get_deviation_from_baseline(client_id, current_rate)
            if deviation > 2.5 and current_rate < 8:  # Low rate but high deviation
                self.attack_classification[client_id] = "low_and_slow"
                return
            
        # Default
        self.attack_classification[client_id] = "normal"
    
    def extract_features(self, client_id: str) -> BehavioralFeatures:

        now = datetime.now()
        one_minute_ago = now - timedelta(minutes=1)
        five_minutes_ago = now - timedelta(minutes=5)
        one_hour_ago = now - timedelta(hours=1)
        
        # Get recent requests
        recent_requests = list(self.client_requests[client_id])
        if not recent_requests:
            return BehavioralFeatures(
                request_frequency=0,            #Rquests per minute
                endpoint_diversity=0,           #Unique endpoints / total requests
                error_rate=0,                   #4xx/5xx responses ratio
                time_of_day=now.hour,           #Hour of request (0-23)
                day_of_week=now.weekday(),      #Day of week (0-6)
                burst_score=0,                  #Variance in request timing
                sequential_access_pattern=0,    #Sequential ID detection
                login_attempt_rate=0,           #Login attempts per minute
                data_access_rate=0,             #Data endpoint access rate
                honey_token_access=False        #Honeytoken usage flag
            )
        
        # Request frequency (requests per minute)
        requests_last_minute = [
            r for r in recent_requests 
            if r['timestamp'] > one_minute_ago
        ]
        request_frequency = len(requests_last_minute)
        
        # Endpoint diversity
        unique_endpoints = len(self.client_endpoints[client_id])
        total_requests = len(recent_requests)
        endpoint_diversity = unique_endpoints / total_requests if total_requests > 0 else 0
        
        # Error rate
        errors_last_hour = [
            e for e in self.client_errors[client_id]
            if e['timestamp'] > one_hour_ago
        ]
        error_rate = len(errors_last_hour) / total_requests if total_requests > 0 else 0
        
        # Burst score (variance in request timing)
        if len(recent_requests) > 1:
            timestamps = [r['timestamp'].timestamp() for r in recent_requests[-10:]]
            if len(timestamps) > 1:
                intervals = np.diff(timestamps)
                burst_score = np.std(intervals) if len(intervals) > 0 else 0
            else:
                burst_score = 0
        else:
            burst_score = 0
            
        # Sequential access pattern (accessing endpoints in order)
        sequential_score = self._calculate_sequential_pattern(client_id)
        
        # Login attempt rate
        login_endpoints = ['/login', '/api/login', '/auth']
        login_attempts = [
            r for r in recent_requests[-20:]
            if any(ep in r['endpoint'] for ep in login_endpoints)
        ]
        login_attempt_rate = len(login_attempts) / 5  # per minute over last 5 mins
        
        # Data access rate (endpoints that return lots of data)
        data_endpoints = ['/api/users', '/api/products', '/api/data']
        data_requests = [
            r for r in recent_requests[-20:]
            if any(ep in r['endpoint'] for ep in data_endpoints)
        ]
        data_access_rate = len(data_requests) / 5
        
        return BehavioralFeatures(
            request_frequency=request_frequency,
            endpoint_diversity=endpoint_diversity,
            error_rate=error_rate,
            time_of_day=now.hour,
            day_of_week=now.weekday(),
            burst_score=burst_score,
            sequential_access_pattern=sequential_score,
            login_attempt_rate=login_attempt_rate,
            data_access_rate=data_access_rate,
            honey_token_access=False  # Will be set by gateway
        )
        
    def _calculate_sequential_pattern(self, client_id: str) -> float:
        """Calculate if client is accessing endpoints in a sequential pattern"""
        recent = list(self.client_requests[client_id])[-20:]
        if len(recent) < 5:
            return 0
            
        # Check for numeric patterns in endpoints (e.g., /users/1, /users/2)
        sequential_count = 0
        for i in range(1, len(recent)):
            prev = recent[i-1]['endpoint']
            curr = recent[i]['endpoint']
            
            # Simple check for sequential IDs
            if prev != curr and self._extract_number(prev) and self._extract_number(curr):
                prev_num = self._extract_number(prev)
                curr_num = self._extract_number(curr)
                if curr_num == prev_num + 1:
                    sequential_count += 1
                    
        return sequential_count / len(recent) if recent else 0
        
    def _extract_number(self, text: str) -> Optional[int]:
        """Extract number from string"""
        import re
        numbers = re.findall(r'\d+', text)
        return int(numbers[-1]) if numbers else None
        
    def calculate_rule_based_score(self, features: BehavioralFeatures, client_id: str = "", request=None) -> Tuple[int, List[str]]:
        """Calculate abuse score based on ALL 7 attack types"""
        score = 0
        reasons = []

        # Special handling for browser clients (more lenient)
        if client_id.startswith("client:browser_") or client_id.startswith("browser_"):
            features.request_frequency = features.request_frequency * 0.3
            features.burst_score = features.burst_score * 0.5
            reasons.append(f"Browser client detected - high leniency applied")
        
        # Only ignore clearly benign low-volume browser refreshes.
        if (
            client_id.startswith("client:browser_")
            and features.endpoint_diversity < 0.2
            and features.request_frequency <= 2
            and not features.honey_token_access
        ):
            return 0, ["Browser auto-refresh - ignoring"]

        # Special handling for known attack types, but keep the raw score moderate.
        attack_type = self.attack_classification.get(client_id, "unknown")
        if attack_type == "enumeration":
            reasons.append(f"Enumeration pattern detected - increasing scrutiny")
            features.sequential_access_pattern = min(features.sequential_access_pattern * 1.25, 1.0)
        elif attack_type == "credential_stuffing":
            reasons.append(f"Credential stuffing pattern detected - increasing scrutiny")
            features.login_attempt_rate = features.login_attempt_rate * 1.15
        elif attack_type == "scraping":
            reasons.append(f"Scraping pattern detected - increasing scrutiny")
            features.request_frequency = features.request_frequency * 1.1
        elif attack_type == "low_and_slow":
            reasons.append(f"🐢 LOW-AND-SLOW pattern detected - subtle deviation from baseline")
            features.request_frequency = features.request_frequency * 1.2
        elif attack_type == "flooding":
            reasons.append(f"💧 FLOODING pattern detected - volumetric attack")
            features.request_frequency = features.request_frequency * 1.3
        elif attack_type == "automation":
            reasons.append(f"🤖 AUTOMATION pattern detected - bot behavior")
            features.burst_score = features.burst_score * 0.7

        # ===== 2.4.1 ENUMERATION =====
        is_enum, enum_score, enum_reason = self.detect_enumeration(client_id)
        if is_enum:
            score += 18
            reasons.append(f"🔢 ENUMERATION: {enum_reason}")
        
        # ===== 2.4.2 CREDENTIAL STUFFING =====
        is_cred, cred_velocity, cred_reason = self.detect_credential_stuffing(client_id)
        if is_cred:
            score += 20
            reasons.append(f"🔐 CREDENTIAL STUFFING: {cred_reason}")
        
        # ===== 2.4.3 WEB SCRAPING =====
        is_scrape, scrape_diversity, scrape_reason = self.detect_web_scraping(client_id)
        if is_scrape:
            score += 16
            reasons.append(f"📊 WEB SCRAPING: {scrape_reason}")
        
        # ===== 2.4.4 FLOODING =====
        is_flood, rps, flood_reason = self.detect_flooding(client_id)
        if is_flood:
            score += 22
            reasons.append(f"💧 FLOODING: {flood_reason}")
        
        # ===== 2.4.5 TOKEN ABUSE =====
        if request:
            auth_token = request.headers.get("Authorization", "").replace("Bearer ", "")
            forwarded = request.headers.get("X-Forwarded-For", "")
            source_ip = forwarded.split(",")[0].strip() if forwarded else None
            is_token_abuse, token_reason = self.detect_token_abuse(client_id, auth_token, source_ip)
            if is_token_abuse:
                score += 18
                reasons.append(f"🔑 TOKEN ABUSE: {token_reason}")
        
        # ===== 2.4.6 AUTOMATION =====
        is_auto, auto_variance, auto_reason = self.detect_automation(client_id)
        if is_auto:
            score += 14
            reasons.append(f"🤖 AUTOMATION: {auto_reason}")
        
        # ===== 2.4.7 SESSION HIJACKING =====
        if request:
            session_id = request.headers.get("X-Session-ID", "")
            forwarded = request.headers.get("X-Forwarded-For", "")
            source_ip = forwarded.split(",")[0].strip() if forwarded else None
            user_agent = request.headers.get("User-Agent", "")
            is_hijack, hijack_reason = self.detect_session_hijacking(
                client_id,
                session_id,
                source_ip,
                user_agent
            )
            if is_hijack:
                score += 24
                reasons.append(f"👤 SESSION HIJACKING: {hijack_reason}")

        # ========== DEVIATION FROM BASELINE (detects low-and-slow) ==========
        if client_id:
            current_rate = features.request_frequency
            deviation = self.get_deviation_from_baseline(client_id, current_rate)
            
            if deviation > 3.0:
                score += 14
                reasons.append(f"🚨 BEHAVIORAL DEVIATION: {deviation:.1f}x normal rate - LOW-AND-SLOW SUSPECT")
            elif deviation > 2.0:
                score += 8
                reasons.append(f"⚠️ Elevated activity: {deviation:.1f}x normal rate")
        
        # ========== DISTRIBUTED ATTACK DETECTION ==========
        suspicious_endpoints = ['/api/users', '/api/login', '/api/products']
        for endpoint in suspicious_endpoints:
            if self.is_distributed_attack(endpoint):
                score += 15
                reasons.append(f"🌐 DISTRIBUTED ATTACK detected on {endpoint} - multiple clients")
                break
        
        # ========== ABNORMAL SEQUENCE DETECTION ==========
        abnormal_sequence_score = self.detect_abnormal_sequence(client_id)
        if abnormal_sequence_score > 0.7:
            score += 14
            reasons.append(f"🔄 Abnormal request sequence detected - potential attack pattern")
        elif abnormal_sequence_score > 0.4:
            score += 8
            reasons.append(f"⚠️ Unusual request sequence")

        # Legacy rules
        # Rule 1: High request frequency
        if features.request_frequency > 8:
            score += 12
            reasons.append(f"High request frequency: {features.request_frequency}/min")
        elif features.request_frequency > 5:
            score += 8
            reasons.append(f"Elevated request frequency: {features.request_frequency}/min")
        elif features.request_frequency > 3:
            score += 4
            reasons.append(f"Moderate request frequency: {features.request_frequency}/min")
            
        # Rule 2: Low endpoint diversity
        if features.endpoint_diversity < 0.2 and features.endpoint_diversity > 0:
            score += 9
            reasons.append(f"Very low endpoint diversity: {features.endpoint_diversity:.2f}")
        elif features.endpoint_diversity < 0.4:
            score += 5
            reasons.append(f"Low endpoint diversity: {features.endpoint_diversity:.2f}")
            
        # Rule 3: High error rate
        if features.error_rate > 0.3:
            score += 10
            reasons.append(f"High error rate: {features.error_rate:.2f}")
        elif features.error_rate > 0.1:
            score += 5
            reasons.append(f"Elevated error rate: {features.error_rate:.2f}")
            
        # Rule 4: Sequential access pattern
        if features.sequential_access_pattern > 0.15:
            score += 14
            reasons.append(f"Sequential access pattern detected")
        elif features.sequential_access_pattern > 0.05:
            score += 8
            reasons.append(f"Possible enumeration pattern")
            
        # Rule 5: Login attempt rate
        if features.login_attempt_rate > 3:
            score += 14
            reasons.append(f"High login attempt rate: {features.login_attempt_rate}/min")
        elif features.login_attempt_rate > 1:
            score += 8
            reasons.append(f"Elevated login attempts: {features.login_attempt_rate}/min")
            
        # Rule 6: Data access rate
        if features.data_access_rate > 10:
            score += 10
            reasons.append(f"High data access rate: {features.data_access_rate}/min")
        elif features.data_access_rate > 5:
            score += 6
            reasons.append(f"Elevated data access: {features.data_access_rate}/min")
            
        # Rule 7: Unusual time of day
        if 0 <= features.time_of_day <= 4:
            score += 3
            reasons.append(f"Unusual access time: {features.time_of_day}:00")
            
        # Rule 8: Burst detection
        if features.burst_score < 0.1 and features.request_frequency > 20:
            score += 8
            reasons.append(f"Automated burst pattern detected")
            
        # Rule 9: Honey token access
        if features.honey_token_access:
            score = 100
            reasons.append(f"HONEY TOKEN ACCESSED - MALICIOUS ACTIVITY CONFIRMED")
            return 100, reasons
        
        # Rule 10: Combined attack patterns
        if attack_type in ["enumeration", "credential_stuffing", "low_and_slow", "flooding", "automation"] and features.request_frequency > 10:
            score += 10
            reasons.append(f"Confirmed {attack_type} attack with high frequency")
            
        return min(score, 100), reasons
    
    def get_attack_classification(self, client_id: str) -> str:
        """Get the classified attack type for a client"""
        return self.attack_classification.get(client_id, "normal")
    
    def get_stats_summary(self) -> dict:
        """Get summary statistics for monitoring"""
        token_reuse_anomalies = sum(
            1 for usage in self.token_usage.values()
            if len(usage.get("ips", set())) > 2 or usage.get("count", 0) > 100
        )
        session_reuse_anomalies = sum(
            1 for ips in self.session_ips.values()
            if len(ips) > 1
        )
        return {
            "total_clients": len(self.client_requests),
            "clients_with_baseline": len(self.client_daily_avg),
            "distributed_attack_endpoints": sum(1 for ep in self.global_endpoint_access 
                                                if self.is_distributed_attack(ep)),
            "low_and_slow_clients": sum(1 for cid in self.attack_classification 
                                       if self.attack_classification[cid] == "low_and_slow"),
            "token_reuse_anomalies": token_reuse_anomalies,
            "session_reuse_anomalies": session_reuse_anomalies,
            "avg_requests_per_client": sum(len(reqs) for reqs in self.client_requests.values()) / max(len(self.client_requests), 1)
        }

    def get_token_usage_snapshot(self, limit: int = 10) -> List[dict]:
        entries = []
        for token_key, usage in self.token_usage.items():
            entries.append({
                "token_key": token_key[:12],
                "usage_count": usage.get("count", 0),
                "unique_clients": len(usage.get("clients", set())),
                "unique_ips": len(usage.get("ips", set())),
                "is_reuse_anomaly": len(usage.get("ips", set())) > 2 or usage.get("count", 0) > 100,
                "first_seen": usage.get("first_seen").isoformat() if usage.get("first_seen") else None,
                "last_seen": usage.get("last_seen").isoformat() if usage.get("last_seen") else None,
            })
        entries.sort(key=lambda item: (-item["unique_ips"], -item["usage_count"], item["token_key"]))
        return entries[:limit]

    def get_session_usage_snapshot(self, limit: int = 10) -> List[dict]:
        entries = []
        for session_id, ips in self.session_ips.items():
            entries.append({
                "session_id": session_id,
                "unique_ips": len(ips),
                "unique_user_agents": len(self.session_ua.get(session_id, set())),
                "is_reuse_anomaly": len(ips) > 1,
                "last_seen": self.session_last_seen.get(session_id).isoformat() if self.session_last_seen.get(session_id) else None,
            })
        entries.sort(key=lambda item: (-item["unique_ips"], -item["unique_user_agents"], item["session_id"]))
        return entries[:limit]
    
    def reset_client(self, client_id: str):
        """Reset all tracking for a client (useful for testing)"""
        if client_id in self.client_requests:
            del self.client_requests[client_id]
        if client_id in self.client_errors:
            del self.client_errors[client_id]
        if client_id in self.client_endpoints:
            del self.client_endpoints[client_id]
        if client_id in self.client_sessions:
            del self.client_sessions[client_id]
        if client_id in self.attack_classification:
            del self.attack_classification[client_id]
        if client_id in self.honeytoken_attempts:
            del self.honeytoken_attempts[client_id]
        if client_id in self.client_long_term:
            del self.client_long_term[client_id]
        if client_id in self.client_daily_avg:
            del self.client_daily_avg[client_id]
        if client_id in self.client_sequences:
            del self.client_sequences[client_id]
        if client_id in self.request_velocity:
            del self.request_velocity[client_id]
        if client_id in self.token_usage:
            del self.token_usage[client_id]
