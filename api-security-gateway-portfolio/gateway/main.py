from fastapi import FastAPI, Request, Depends, HTTPException
from fastapi.responses import JSONResponse
from typing import Optional
import uvicorn
from datetime import datetime
import logging

from gateway import APISecurityGateway
from models import RiskLevel, Action
from config import Config

# Create FastAPI app
app = FastAPI(
    title="API Security Gateway",
    description="Real-Time Behaviour-Based API Protection System with 7 Attack Type Detection",
    version="2.0.0"
)

# Initialize gateway
gateway = APISecurityGateway(app)

# Sample backend API endpoints
@app.get("/")
async def root():
    return {
        "message": "API Security Gateway",
        "version": "2.0.0",
        "features": [
            "Behaviour-based abuse detection",
            "AI-powered anomaly detection",
            "Honey tokens for deception",
            "Real-time mitigation",
            "7 Attack Type Detection:",
            "  - 🔢 Enumeration (ID Guessing)",
            "  - 🔐 Credential Stuffing",
            "  - 📊 Web Scraping",
            "  - 💧 Flooding/DDoS",
            "  - 🤖 Automation/Bot Detection",
            "  - 🔑 Token Abuse",
            "  - 👤 Session Hijacking",
            "  - 🐢 Low & Slow Attacks"
        ]
    }

@app.get("/api/health")
async def health():
    return {"status": "healthy", "timestamp": datetime.now()}

@app.get("/api/users")
async def get_users(request: Request):
    """Sample endpoint returning user data"""
    # This would normally fetch from database
    return {
        "users": [
            {"id": 1, "name": "John Doe"},
            {"id": 2, "name": "Jane Smith"}
        ],
        "count": 2
    }

@app.get("/api/users/{user_id}")
async def get_user(user_id: int):
    """Get specific user"""
    return {"id": user_id, "name": f"User {user_id}"}

@app.post("/api/login")
async def login(username: str = None, password: str = None, request: Request = None):
    """Sample login endpoint"""
    # Try to get from JSON body if provided
    if request:
        try:
            body = await request.json()
            username = body.get('username', username)
            password = body.get('password', password)
        except:
            pass
    
    # Simulate login validation
    if username == "admin" and password == "password":
        return {"access_token": "sample_jwt_token", "token_type": "Bearer"}
    raise HTTPException(status_code=401, detail="Invalid credentials")

@app.get("/api/products")
async def get_products():
    """Sample products endpoint"""
    return {
        "products": [
            {"id": 1, "name": "Product A", "price": 100},
            {"id": 2, "name": "Product B", "price": 200}
        ]
    }

@app.get("/api/admin/stats")
async def admin_stats():
    """Admin endpoint with sensitive data"""
    return {
        "total_users": 1000,
        "total_requests": 50000,
        "active_sessions": 250
    }

@app.get("/api/search")
async def search(q: str = None):
    """Search endpoint"""
    return {"query": q, "results": ["result1", "result2"]}

@app.get("/api/data")
async def get_data():
    """Data endpoint for scraping detection"""
    return {"data": "sensitive information"}

# ========== GATEWAY STATISTICS ENDPOINTS ==========

@app.get("/api/gateway/stats")
async def gateway_stats():
    """Get gateway security statistics"""
    return gateway.get_stats()

@app.get("/api/gateway/attackers")
async def get_attackers():
    """Get information about attackers who used honey tokens"""
    return gateway.get_attackers()

@app.get("/api/gateway/blocked")
async def get_blocked_clients():
    """Get list of blocked clients"""
    blocked = []
    for client_id, action in gateway.client_actions.items():
        if action.action == Action.BLOCK:
            blocked.append({
                "client_id": client_id,
                "score": action.abuse_score,
                "reason": action.reason,
                "timestamp": action.timestamp.isoformat() if action.timestamp else None
            })
    return {"blocked_clients": blocked, "count": len(blocked)}

@app.get("/api/gateway/honeytokens")
async def get_honey_token_access():
    """Get honey token access logs"""
    accessed = gateway.honey_token_manager.get_accessed_tokens()
    return {
        "honey_tokens_accessed": accessed,
        "count": len(accessed)
    }

@app.get("/api/gateway/whitelist/status")
async def get_whitelist_status():
    """Get current whitelist status"""
    return {
        "whitelisted_count": len(gateway.whitelisted_clients),
        "trusted_browsers": len(gateway.trusted_browser_sessions),
        "whitelisted_ids": list(gateway.whitelisted_clients)
    }

@app.post("/api/gateway/whitelist/{client_id}")
async def add_to_whitelist(client_id: str):
    """Add a client to whitelist"""
    gateway.add_to_whitelist(f"client:{client_id}")
    return {"status": "whitelisted", "client_id": client_id}

@app.delete("/api/gateway/whitelist/{client_id}")
async def remove_from_whitelist(client_id: str):
    """Remove a client from whitelist"""
    gateway.remove_from_whitelist(f"client:{client_id}")
    return {"status": "removed", "client_id": client_id}

@app.post("/api/gateway/reset/{client_id}")
async def reset_client(client_id: str):
    """Reset client's abuse score and tracking"""
    gateway.behaviour_analyzer.reset_client(client_id)
    if client_id in gateway.client_actions:
        del gateway.client_actions[client_id]
    if client_id in gateway.request_counts:
        del gateway.request_counts[client_id]
    return {"message": f"Client {client_id} reset", "status": "success"}

@app.get("/api/gateway/attack-types/stats")
async def get_attack_type_stats():
    """Get statistics on detected attack types"""
    attackers = gateway.honey_token_manager.get_caught_attackers()
    attack_counts = {
        "enumeration": 0,
        "credential_stuffing": 0,
        "scraping": 0,
        "flooding": 0,
        "automation": 0,
        "token_abuse": 0,
        "session_hijack": 0,
        "low_and_slow": 0,
        "unknown": 0
    }
    
    for attacker in attackers:
        attack_type = attacker.get('attack_type', 'unknown').lower()
        if attack_type in attack_counts:
            attack_counts[attack_type] += 1
        else:
            attack_counts['unknown'] += 1
    
    return {
        "attack_counts": attack_counts,
        "total_attackers": len(attackers),
        "timestamp": datetime.now().isoformat()
    }

# ========== HONEYPOT DETAILS ENDPOINTS ==========

@app.get("/api/security/attackers")
async def get_security_attackers():
    """Get information about attackers who triggered honey tokens"""
    attackers = gateway.honey_token_manager.get_caught_attackers()
    return {
        "attackers": attackers,
        "count": len(attackers),
        "timestamp": datetime.now().isoformat()
    }

@app.get("/api/security/attacker/{attacker_id}")
async def get_attacker_details(attacker_id: str):
    """Get detailed information about a specific attacker"""
    attackers = gateway.honey_token_manager.get_caught_attackers()
    for attacker in attackers:
        if str(attacker.get('caught_at', '')).find(attacker_id) != -1:
            return attacker
    return {"error": "Attacker not found"}, 404

@app.get("/api/security/honeytokens/stats")
async def get_honeytoken_stats():
    """Get honeytoken statistics"""
    return gateway.honey_token_manager.get_stats()

# ========== HEALTH AND DEBUG ENDPOINTS ==========

@app.get("/api/debug/whitelist")
async def debug_whitelist():
    """Debug endpoint to check whitelist status"""
    return {
        "whitelisted_clients": list(gateway.whitelisted_clients),
        "trusted_browsers": list(gateway.trusted_browser_sessions.keys()),
        "total_trusted": len(gateway.trusted_browser_sessions)
    }

@app.get("/api/debug/client/{client_id}")
async def debug_client(client_id: str):
    """Debug endpoint to check client status"""
    full_client_id = f"client:{client_id}" if not client_id.startswith("client:") else client_id
    
    is_whitelisted = gateway.is_browser_whitelisted(full_client_id)
    action = gateway.client_actions.get(full_client_id)
    attack_type = gateway.behaviour_analyzer.get_attack_classification(full_client_id)
    
    return {
        "client_id": full_client_id,
        "is_whitelisted": is_whitelisted,
        "current_action": action.action.value if action else "none",
        "abuse_score": action.abuse_score if action else 0,
        "attack_type": attack_type,
        "request_count": len(gateway.request_counts.get(full_client_id, []))
    }

# ========== ERROR HANDLERS ==========

@app.exception_handler(HTTPException)
async def http_exception_handler(request: Request, exc: HTTPException):
    return JSONResponse(
        status_code=exc.status_code,
        content={"error": exc.detail}
    )

@app.exception_handler(Exception)
async def general_exception_handler(request: Request, exc: Exception):
    logging.error(f"Unhandled exception: {exc}")
    return JSONResponse(
        status_code=500,
        content={"error": "Internal server error"}
    )

# ========== MAIN ENTRY POINT ==========

if __name__ == "__main__":
    uvicorn.run(
        "main:app",
        host=Config.GATEWAY_HOST,
        port=Config.GATEWAY_PORT,
        reload=False,
        log_level=Config.LOG_LEVEL.lower()
    )
