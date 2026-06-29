"""
Simple Demo API - This is the backend API we're protecting
Supports testing for all 7 attack types:
- Enumeration (sequential ID access)
- Credential Stuffing (login attempts)
- Web Scraping (rapid data extraction)
- Flooding (high request volume)
- Automation (bot-like timing)
- Token Abuse (token reuse detection)
- Session Hijacking (session tracking)
"""

from flask import Flask, jsonify, request, session
from flask_cors import CORS
import time
import random
import hashlib
import uuid
from datetime import datetime, timedelta
from functools import wraps

app = Flask(__name__)
app.secret_key = 'demo_secret_key_12345'  # For session management
CORS(app)  # Allow requests from website and gateway

# Mock database
users_db = {
    1: {"name": "Alice", "email": "alice@example.com", "role": "user", "last_login": None},
    2: {"name": "Bob", "email": "bob@example.com", "role": "user", "last_login": None},
    3: {"name": "Charlie", "email": "charlie@example.com", "role": "user", "last_login": None},
    4: {"name": "Admin", "email": "admin@example.com", "role": "admin", "last_login": None},
    5: {"name": "David", "email": "david@example.com", "role": "user", "last_login": None},
    6: {"name": "Eve", "email": "eve@example.com", "role": "user", "last_login": None},
}

products_db = {
    1: {"name": "Laptop", "price": 999.99, "stock": 50, "category": "electronics"},
    2: {"name": "Mouse", "price": 29.99, "stock": 200, "category": "electronics"},
    3: {"name": "Keyboard", "price": 79.99, "stock": 150, "category": "electronics"},
    4: {"name": "Monitor", "price": 299.99, "stock": 30, "category": "electronics"},
    5: {"name": "Desk", "price": 199.99, "stock": 25, "category": "furniture"},
    6: {"name": "Chair", "price": 149.99, "stock": 40, "category": "furniture"},
    7: {"name": "Book", "price": 19.99, "stock": 500, "category": "media"},
    8: {"name": "Headphones", "price": 89.99, "stock": 100, "category": "electronics"},
}

# Token storage for token abuse detection
valid_tokens = {}
sessions = {}

# Track API calls for monitoring
api_calls = []

def generate_token(username: str, role: str) -> str:
    """Generate a unique token for authenticated users"""
    token_data = f"{username}:{role}:{datetime.now().isoformat()}:{uuid.uuid4()}"
    token = hashlib.sha256(token_data.encode()).hexdigest()
    valid_tokens[token] = {
        "username": username,
        "role": role,
        "created_at": datetime.now(),
        "expires_at": datetime.now() + timedelta(hours=1)
    }
    return token

def verify_token(token: str) -> dict:
    """Verify if token is valid (for token abuse detection)"""
    if token in valid_tokens:
        token_info = valid_tokens[token]
        if token_info["expires_at"] > datetime.now():
            return token_info
        else:
            del valid_tokens[token]
    return None

def require_auth(f):
    """Decorator to require authentication"""
    @wraps(f)
    def decorated(*args, **kwargs):
        auth_header = request.headers.get('Authorization', '')
        token = auth_header.replace('Bearer ', '')
        
        if token:
            token_info = verify_token(token)
            if token_info:
                request.user = token_info
                return f(*args, **kwargs)
        
        return jsonify({"error": "Authentication required"}), 401
    return decorated

def require_admin(f):
    """Decorator to require admin role"""
    @wraps(f)
    def decorated(*args, **kwargs):
        auth_header = request.headers.get('Authorization', '')
        token = auth_header.replace('Bearer ', '')
        
        if token:
            token_info = verify_token(token)
            if token_info and token_info["role"] == "admin":
                request.user = token_info
                return f(*args, **kwargs)
        
        return jsonify({"error": "Admin access required"}), 403
    return decorated

@app.route('/')
def home():
    return jsonify({
        "name": "Demo API",
        "version": "2.0.0",
        "description": "Backend API protected by Security Gateway",
        "attack_testing_endpoints": [
            "/api/health - Health check",
            "/api/users - User enumeration target",
            "/api/users/<id> - Sequential ID enumeration",
            "/api/products - Product data (scraping target)",
            "/api/login - Credential stuffing target",
            "/api/search - Search endpoint",
            "/api/data - Large data (scraping target)",
            "/api/admin/stats - Admin only (requires auth)"
        ]
    })

@app.route('/api/health')
def health():
    """Health check endpoint - low value, high frequency for flooding tests"""
    return jsonify({
        "status": "healthy",
        "time": datetime.now().isoformat(),
        "uptime": "24h"
    })

@app.route('/api/users')
def get_users():
    """Get all users (sensitive data - target for scraping)"""
    time.sleep(0.05)  # Small delay
    
    minimal = request.args.get('minimal', 'false').lower() == 'true'
    
    if minimal:
        # Return only names (for website display)
        return jsonify({
            "users": [{"id": k, "name": v["name"]} for k, v in users_db.items()]
        })
    else:
        # Return full data (what attackers want for scraping)
        return jsonify({
            "users": users_db,
            "count": len(users_db)
        })

@app.route('/api/users/<int:user_id>')
def get_user(user_id):
    """
    Get specific user - TARGET FOR ENUMERATION ATTACKS
    Attackers will try sequential IDs: /api/users/1, /api/users/2, etc.
    """
    time.sleep(0.05)
    
    # Simulate realistic behavior - some users exist, some don't
    if user_id in users_db:
        return jsonify(users_db[user_id])
    else:
        # Return 404 for non-existent users (enumeration detection)
        return jsonify({"error": "User not found"}), 404

@app.route('/api/products')
def get_products():
    """Get products - TARGET FOR WEB SCRAPING"""
    time.sleep(0.05)
    
    # Support pagination for realistic API behavior
    page = request.args.get('page', 1, type=int)
    per_page = request.args.get('per_page', 10, type=int)
    
    products_list = [{"id": k, **v} for k, v in products_db.items()]
    start = (page - 1) * per_page
    end = start + per_page
    
    return jsonify({
        "products": products_list[start:end],
        "total": len(products_db),
        "page": page,
        "per_page": per_page
    })

@app.route('/api/login', methods=['POST'])
def login():
    """
    Login endpoint - TARGET FOR CREDENTIAL STUFFING
    Attackers try many username/password combinations
    """
    data = request.json or {}
    username = data.get('username', '')
    password = data.get('password', '')
    token = data.get('token', '')  # For honeytoken detection
    
    # Simulate login processing delay
    time.sleep(0.2)
    
    # Record login attempt for monitoring
    api_calls.append({
        "endpoint": "/api/login",
        "username": username,
        "timestamp": datetime.now().isoformat()
    })
    
    # Valid credentials for testing
    valid_credentials = {
        "admin": "admin123",
        "user": "user123",
        "alice": "alice123",
        "bob": "bob123",
        "charlie": "charlie123"
    }
    
    # Check if credentials are valid
    if username in valid_credentials and valid_credentials[username] == password:
        # Successful login
        role = "admin" if username == "admin" else "user"
        auth_token = generate_token(username, role)
        
        # Update last login
        for uid, user in users_db.items():
            if user["name"].lower() == username.lower():
                user["last_login"] = datetime.now().isoformat()
                break
        
        return jsonify({
            "success": True,
            "access_token": auth_token,
            "token_type": "Bearer",
            "expires_in": 3600,
            "user": {
                "username": username,
                "role": role
            }
        })
    else:
        # Failed login - triggers credential stuffing detection
        return jsonify({"success": False, "error": "Invalid credentials"}), 401

@app.route('/api/logout', methods=['POST'])
def logout():
    """Logout endpoint - invalidate token"""
    auth_header = request.headers.get('Authorization', '')
    token = auth_header.replace('Bearer ', '')
    
    if token in valid_tokens:
        del valid_tokens[token]
        return jsonify({"success": True, "message": "Logged out"})
    
    return jsonify({"success": False, "error": "Invalid token"}), 401

@app.route('/api/search')
def search():
    """Search endpoint"""
    query = request.args.get('q', '')
    time.sleep(0.1)
    
    # Search in products
    results = []
    for pid, product in products_db.items():
        if query.lower() in product['name'].lower():
            results.append({"id": pid, **product})
    
    return jsonify({
        "results": results,
        "count": len(results),
        "query": query
    })

@app.route('/api/data')
def get_data():
    """
    Large data endpoint - TARGET FOR DATA SCRAPING
    Returns lots of data that scrapers want to extract
    """
    # Generate large response to simulate valuable data
    page = request.args.get('page', 1, type=int)
    per_page = request.args.get('per_page', 100, type=int)
    
    # Generate mock data
    all_data = []
    for i in range(1000):  # 1000 items total
        all_data.append({
            "id": i,
            "value": f"data_item_{i}",
            "timestamp": datetime.now().isoformat(),
            "random_value": random.random(),
            "sensitive_field": f"secret_{hashlib.md5(str(i).encode()).hexdigest()[:8]}"
        })
    
    start = (page - 1) * per_page
    end = start + per_page
    
    return jsonify({
        "data": all_data[start:end],
        "total": len(all_data),
        "page": page,
        "per_page": per_page,
        "has_more": end < len(all_data)
    })

@app.route('/api/admin/stats')
@require_admin
def admin_stats():
    """Admin-only endpoint - requires authentication"""
    return jsonify({
        "total_users": len(users_db),
        "total_products": len(products_db),
        "api_calls_today": len(api_calls),
        "active_tokens": len(valid_tokens),
        "active_sessions": len(sessions),
        "server_time": datetime.now().isoformat(),
        "users": list(users_db.values())
    })

@app.route('/api/profile')
@require_auth
def get_profile():
    """Get current user profile - requires authentication"""
    return jsonify({
        "username": request.user["username"],
        "role": request.user["role"],
        "authenticated": True,
        "token_valid_until": request.user["expires_at"].isoformat()
    })

@app.route('/api/session/start', methods=['POST'])
def start_session():
    """Start a new session - for session hijacking detection"""
    session_id = str(uuid.uuid4())
    sessions[session_id] = {
        "created_at": datetime.now(),
        "ip": request.remote_addr,
        "user_agent": request.headers.get('User-Agent', 'unknown')
    }
    
    response = jsonify({
        "session_id": session_id,
        "message": "Session created"
    })
    response.set_cookie('session_id', session_id)
    return response

@app.route('/api/session/check')
def check_session():
    """Check session - for session hijacking detection"""
    session_id = request.cookies.get('session_id') or request.headers.get('X-Session-ID')
    
    if session_id and session_id in sessions:
        return jsonify({
            "valid": True,
            "session_id": session_id,
            "created_at": sessions[session_id]["created_at"].isoformat()
        })
    
    return jsonify({"valid": False}), 401

# Error handlers
@app.errorhandler(404)
def not_found(error):
    return jsonify({"error": "Endpoint not found"}), 404

@app.errorhandler(500)
def internal_error(error):
    return jsonify({"error": "Internal server error"}), 500

# API call logging middleware
@app.before_request
def log_request():
    """Log all requests for monitoring"""
    api_calls.append({
        "endpoint": request.path,
        "method": request.method,
        "ip": request.remote_addr,
        "timestamp": datetime.now().isoformat()
    })
    
    # Keep only last 1000 calls
    while len(api_calls) > 1000:
        api_calls.pop(0)

if __name__ == '__main__':
    print("=" * 60)
    print("🚀 Demo API Starting in Docker...")
    print("=" * 60)
    print(f"📡 Internal URL: http://demo-api:5000")
    print(f"🔗 Access through gateway at: http://localhost:8001")
    print(f"🌐 Direct API access: http://localhost:5001")
    print("\n📋 Attack Testing Endpoints:")
    print("   🔢 Enumeration:    GET /api/users/1, /api/users/2...")
    print("   🔐 Cred Stuffing:  POST /api/login")
    print("   📊 Web Scraping:   GET /api/products, /api/data")
    print("   💧 Flooding:       GET /api/health (rapid requests)")
    print("   🤖 Automation:     Perfectly timed requests")
    print("   🔑 Token Abuse:    Reuse tokens across IPs")
    print("   👤 Session Hijack: Same session from different IPs")
    print("=" * 60)
    
    app.run(host='0.0.0.0', port=5000, debug=False)
