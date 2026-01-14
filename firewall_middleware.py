# firewall_middleware.py - Three-layer firewall implementation

from flask import request, jsonify
from functools import wraps
from datetime import datetime, timedelta
from data import find_user_by_token

# ============================================
# LAYER 3: NETWORK LAYER (INTERNET LAYER) - IP FILTERING
# ============================================

# Blocked IPs (simulated attackers)
BLOCKED_IPS = ["192.168.1.100", "10.0.0.50", "172.16.0.99"]

# Allowed IPs (whitelist - optional, if empty all IPs allowed except blacklist)
ALLOWED_IPS = []  # Empty means all IPs allowed (except blacklist)


def check_ip_filter():
    """
    Layer 3: Network Layer (Internet Layer) - IP-based filtering
    Checks if the client IP is allowed or blocked
    """
    # Get client IP (or simulated IP from header for testing)
    client_ip = request.headers.get('X-Simulated-IP', request.remote_addr)

    # Check if IP is in blacklist
    if client_ip in BLOCKED_IPS:
        print(f"[LAYER 3 - BLOCKED] IP {client_ip} is blacklisted")
        return jsonify({
            "error": "Access Denied",
            "message": "Your IP address is blocked",
            "layer": "Layer 3 - Network Layer",
            "ip": client_ip
        }), 403

    # If whitelist exists and IP not in it, block
    if ALLOWED_IPS and client_ip not in ALLOWED_IPS:
        print(f"[LAYER 3 - BLOCKED] IP {client_ip} not in whitelist")
        return jsonify({
            "error": "Access Denied",
            "message": "Your IP address is not whitelisted",
            "layer": "Layer 3 - Network Layer",
            "ip": client_ip
        }), 403

    print(f"[LAYER 3 - PASSED] IP {client_ip} is allowed")
    return None  # None means passed


# ============================================
# LAYER 4: TRANSPORT LAYER - PORT & RATE LIMITING
# ============================================

# Port filtering configuration
ALLOWED_PORTS = [5000, 5001, 8080]
BLOCKED_PORTS = [8888, 9999]

# Rate limiting configuration
RATE_LIMIT_REQUESTS = 20  # Maximum requests
RATE_LIMIT_WINDOW = 60  # Per 60 seconds (1 minute)

# In-memory storage for tracking requests
request_history = {}


def check_port_filter():
    """
    Layer 4: Transport Layer - Port filtering
    Checks if the server port is allowed
    """
    server_port = int(request.environ.get('SERVER_PORT', 5000))

    # Check if port is explicitly blocked
    if server_port in BLOCKED_PORTS:
        print(f"[LAYER 4 - BLOCKED] Port {server_port} is blocked")
        return jsonify({
            "error": "Access Denied",
            "message": f"Port {server_port} is not allowed",
            "layer": "Layer 4 - Transport Layer",
            "port": server_port
        }), 403

    # If allowed ports list exists, check if port is in it
    if ALLOWED_PORTS and server_port not in ALLOWED_PORTS:
        print(f"[LAYER 4 - BLOCKED] Port {server_port} not in allowed list")
        return jsonify({
            "error": "Access Denied",
            "message": f"Port {server_port} is not in allowed ports",
            "layer": "Layer 4 - Transport Layer",
            "port": server_port
        }), 403

    print(f"[LAYER 4 - PASSED] Port {server_port} is allowed")
    return None


def check_rate_limit():
    """
    Layer 4: Transport Layer - Rate limiting
    Limits number of requests per IP address
    """
    client_ip = request.headers.get('X-Simulated-IP', request.remote_addr)
    current_time = datetime.now()

    # Initialize history for this IP if not exists
    if client_ip not in request_history:
        request_history[client_ip] = []

    # Remove old requests outside the time window
    request_history[client_ip] = [
        timestamp for timestamp in request_history[client_ip]
        if current_time - timestamp < timedelta(seconds=RATE_LIMIT_WINDOW)
    ]

    # Check if rate limit exceeded
    if len(request_history[client_ip]) >= RATE_LIMIT_REQUESTS:
        print(f"[LAYER 4 - BLOCKED] Rate limit exceeded for IP {client_ip}")
        return jsonify({
            "error": "Too Many Requests",
            "message": f"Rate limit exceeded. Max {RATE_LIMIT_REQUESTS} requests per {RATE_LIMIT_WINDOW} seconds",
            "layer": "Layer 4 - Transport Layer",
            "ip": client_ip,
            "retry_after": RATE_LIMIT_WINDOW
        }), 429

    # Add current request to history
    request_history[client_ip].append(current_time)
    print(
        f"[LAYER 4 - PASSED] Rate limit OK for IP {client_ip} ({len(request_history[client_ip])}/{RATE_LIMIT_REQUESTS})")

    return None


# ============================================
# LAYER 5: APPLICATION LAYER - AUTHENTICATION & AUTHORIZATION
# ============================================

def check_authentication():
    """
    Layer 5: Application Layer - Token-based authentication
    Checks if user provided valid authentication token
    """
    # Get token from Authorization header
    auth_header = request.headers.get('Authorization')

    if not auth_header:
        print(f"[LAYER 5 - BLOCKED] No authentication token provided")
        error = jsonify({
            "error": "Unauthorized",
            "message": "Authentication required. Please provide a token.",
            "layer": "Layer 5 - Application Layer"
        }), 401
        return None, error

    # Extract token (format: "Bearer <token>")
    token = auth_header.replace("Bearer ", "")

    # Find user by token
    user = find_user_by_token(token)

    if not user:
        print(f"[LAYER 5 - BLOCKED] Invalid token provided")
        error = jsonify({
            "error": "Unauthorized",
            "message": "Invalid authentication token",
            "layer": "Layer 5 - Application Layer"
        }), 401
        return None, error

    print(f"[LAYER 5 - PASSED] User authenticated: {user.get('name', user.get('username'))}")
    return user, None

    # Extract token (format: "Bearer <token>")
    token = auth_header.replace("Bearer ", "")

    # Find user by token
    user = find_user_by_token(token)

    if not user:
        print(f"[LAYER 5 - BLOCKED] Invalid token provided")
        return None, jsonify({
            "error": "Unauthorized",
            "message": "Invalid authentication token",
            "layer": "Layer 5 - Application Layer"
        }), 401

    print(f"[LAYER 5 - PASSED] User authenticated: {user.get('name', user.get('username'))}")
    return user, None


def require_role(required_role):
    """
    Layer 5: Application Layer - Role-based authorization
    Decorator to check if user has required role
    """

    def decorator(f):
        @wraps(f)
        def decorated_function(*args, **kwargs):
            user, error_response = check_authentication()

            if error_response:
                return error_response

            # Check if user has required role
            if user["role"] != required_role:
                print(f"[LAYER 5 - BLOCKED] User {user.get('name')} doesn't have {required_role} role")
                return jsonify({
                    "error": "Forbidden",
                    "message": f"Access denied. {required_role.capitalize()} role required.",
                    "layer": "Layer 5 - Application Layer",
                    "your_role": user["role"]
                }), 403

            print(f"[LAYER 5 - PASSED] User {user.get('name')} has {required_role} role")

            # Pass user info to the route
            return f(user=user, *args, **kwargs)

        return decorated_function

    return decorator


# ============================================
# COMBINED FIREWALL CHECK
# ============================================

def firewall_check():
    """
    Combined firewall check - runs all layers in order
    Returns error response if any layer blocks the request
    """
    # Layer 3: IP filtering
    layer3_result = check_ip_filter()
    if layer3_result:
        return layer3_result

    # Layer 4: Port filtering
    layer4_port_result = check_port_filter()
    if layer4_port_result:
        return layer4_port_result

    # Layer 4: Rate limiting
    layer4_rate_result = check_rate_limit()
    if layer4_rate_result:
        return layer4_rate_result

    # All layers passed
    return None