#!/usr/bin/env python3
"""
Firewall Layer Testing Script
Tests all 3 layers of the TCP/IP firewall model
"""

import requests
import json
import time

# Configuration
PORT = 8080
BASE_URL = f"http://localhost:{PORT}"

# Test tokens
ALICE_TOKEN = "student_alice_token_12345"
ADMIN_TOKEN = "admin_secret_token_99999"

def print_header(text):
    print("\n" + "="*60)
    print(f"🛡️  {text}")
    print("="*60 + "\n")

def print_test(test_name, expected):
    print(f"📝 {test_name}")
    print(f"Expected: {expected}")
    print("-" * 60)

def print_response(response):
    try:
        print(f"Status: {response.status_code}")
        print(f"Response: {json.dumps(response.json(), indent=2)}")
    except:
        print(f"Status: {response.status_code}")
        print(f"Response: {response.text}")
    print()

# ============================================
# LAYER 3: NETWORK LAYER - IP FILTERING
# ============================================

print_header("LAYER 3: NETWORK LAYER - IP FILTERING")

print_test("Test 1: Allowed IP", "SUCCESS")
response = requests.get(f"{BASE_URL}/health")
print_response(response)

print_test("Test 2: Blocked IP (192.168.1.100)", "BLOCKED by Layer 3")
response = requests.get(f"{BASE_URL}/health", headers={"X-Simulated-IP": "192.168.1.100"})
print_response(response)

print_test("Test 3: Blocked IP (10.0.0.50)", "BLOCKED by Layer 3")
response = requests.get(f"{BASE_URL}/health", headers={"X-Simulated-IP": "10.0.0.50"})
print_response(response)

# ============================================
# LAYER 4: TRANSPORT LAYER - RATE LIMITING
# ============================================

print_header("LAYER 4: TRANSPORT LAYER - RATE LIMITING")

print_test("Test 4: Rate Limiting", "First 20 requests succeed, then BLOCKED")
simulated_ip = "10.10.10.10"
for i in range(1, 26):
    response = requests.get(
        f"{BASE_URL}/health",
        headers={"X-Simulated-IP": simulated_ip}
    )
    if response.status_code == 429:
        print(f"Request {i}: ⛔ RATE LIMITED (429)")
        print_response(response)
        break
    else:
        print(f"Request {i}: ✅ OK (200)")

print()

# ============================================
# LAYER 5: APPLICATION LAYER - AUTHENTICATION
# ============================================

print_header("LAYER 5: APPLICATION LAYER - AUTHENTICATION")

print_test("Test 5: Access Protected Endpoint Without Token", "BLOCKED (401)")
response = requests.get(f"{BASE_URL}/api/student/schedule")
print_response(response)

print_test("Test 6: Access Protected Endpoint With Valid Token", "SUCCESS")
response = requests.get(
    f"{BASE_URL}/api/student/schedule",
    headers={"Authorization": f"Bearer {ALICE_TOKEN}"}
)
print_response(response)

# ============================================
# LAYER 5: APPLICATION LAYER - AUTHORIZATION
# ============================================

print_header("LAYER 5: APPLICATION LAYER - AUTHORIZATION")

print_test("Test 7: Student Tries Admin Endpoint", "BLOCKED (403 Forbidden)")
response = requests.get(
    f"{BASE_URL}/api/admin/students",
    headers={"Authorization": f"Bearer {ALICE_TOKEN}"}
)
print_response(response)

print_test("Test 8: Admin Accesses Admin Endpoint", "SUCCESS")
response = requests.get(
    f"{BASE_URL}/api/admin/students",
    headers={"Authorization": f"Bearer {ADMIN_TOKEN}"}
)
print_response(response)

# ============================================
# SUMMARY
# ============================================

print("\n" + "="*60)
print("✅ ALL TESTS COMPLETED")
print("="*60)
print("\n📋 TCP/IP Model - 5 Layers Tested:")
print("  ✓ Layer 3: Network Layer (IP Filtering)")
print("  ✓ Layer 4: Transport Layer (Port & Rate Limiting)")
print("  ✓ Layer 5: Application Layer (Authentication & Authorization)")
print("\nCheck your Flask terminal to see the firewall logs!")