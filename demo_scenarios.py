#!/usr/bin/env python3
"""
Demo scenarios for Wireshark capture
Run this while Wireshark is capturing to show all firewall layers
"""

import requests
import time

PORT = 8080
BASE_URL = f"http://localhost:{PORT}"

ALICE_TOKEN = "student_alice_token_12345"
ADMIN_TOKEN = "admin_secret_token_99999"


def pause(seconds=2):
    """Pause between requests for clear Wireshark capture"""
    print(f"\n⏸️  Pausing {seconds} seconds...\n")
    time.sleep(seconds)


print("=" * 70)
print("🎬 FIREWALL DEMO - Follow along in Wireshark!")
print("=" * 70)

input("\n➡️  Press ENTER to start Demo Scenario 1: Successful Request...")

# Scenario 1: Successful request
print("\n" + "=" * 70)
print("SCENARIO 1: Successful Request (All Layers Pass)")
print("=" * 70)
print("Making request to /health endpoint...")
response = requests.get(f"{BASE_URL}/health")
print(f"✅ Status: {response.status_code}")
print(f"Response: {response.json()}")
pause(3)

input("\n➡️  Press ENTER for Demo Scenario 2: Blocked IP (Layer 3)...")

# Scenario 2: Blocked IP
print("\n" + "=" * 70)
print("SCENARIO 2: Blocked IP (Layer 3 - Network Layer)")
print("=" * 70)
print("Simulating request from blacklisted IP: 192.168.1.100")
response = requests.get(
    f"{BASE_URL}/health",
    headers={"X-Simulated-IP": "192.168.1.100"}
)
print(f"⛔ Status: {response.status_code}")
print(f"Response: {response.json()}")
pause(3)

input("\n➡️  Press ENTER for Demo Scenario 3: Rate Limiting (Layer 4)...")

# Scenario 3: Rate limiting
print("\n" + "=" * 70)
print("SCENARIO 3: Rate Limiting (Layer 4 - Transport Layer)")
print("=" * 70)
print("Sending 22 requests rapidly from IP 10.10.10.10...")

simulated_ip = "10.10.10.10"
for i in range(1, 23):
    response = requests.get(
        f"{BASE_URL}/health",
        headers={"X-Simulated-IP": simulated_ip}
    )

    if response.status_code == 200:
        print(f"Request {i:2d}: ✅ OK (200)")
    elif response.status_code == 429:
        print(f"Request {i:2d}: ⛔ RATE LIMITED (429)")
        print(f"Response: {response.json()}")
        break

    time.sleep(0.1)  # Small delay between requests

pause(3)

input("\n➡️  Press ENTER for Demo Scenario 4: Blocked Port (Layer 4)...")

# Scenario 4: Blocked port
print("\n" + "=" * 70)
print("SCENARIO 4: Blocked Port (Layer 4 - Transport Layer)")
print("=" * 70)
print("Note: To fully demonstrate this, you would need to run Flask on a blocked port.")
print("Blocked ports in our configuration: 8888, 9999")
print("Allowed ports: 5000, 5001, 8080")
print("")
print("Current server is running on port 8080 (allowed).")
print("If we tried to run on port 8888, all requests would be blocked at Layer 4.")
print("")
print("Example command to test: python app.py (change port to 8888 in code)")
print("Result: All requests → Port 8888 blocked → HTTP 403")
pause(3)

input("\n➡️  Press ENTER for Demo Scenario 5: No Authentication (Layer 5)...")

# Scenario 5: No authentication
print("\n" + "=" * 70)
print("SCENARIO 5: No Authentication (Layer 5 - Application Layer)")
print("=" * 70)
print("Trying to access /api/student/schedule without token...")
response = requests.get(f"{BASE_URL}/api/student/schedule")
print(f"⛔ Status: {response.status_code}")
try:
    print(f"Response: {response.json()}")
except:
    print(f"Response (text): {response.text}")
pause(3)

input("\n➡️  Press ENTER for Demo Scenario 6: Wrong Role (Layer 5)...")

# Scenario 6: Wrong role (student trying admin endpoint)
print("\n" + "=" * 70)
print("SCENARIO 6: Wrong Role - Authorization Failed (Layer 5)")
print("=" * 70)
print("Student (Alice) trying to access admin endpoint...")
response = requests.get(
    f"{BASE_URL}/api/admin/students",
    headers={"Authorization": f"Bearer {ALICE_TOKEN}"}
)
print(f"⛔ Status: {response.status_code}")
print(f"Response: {response.json()}")
pause(3)

input("\n➡️  Press ENTER for Demo Scenario 7: Successful Admin Access...")

# Scenario 7: Successful admin access
print("\n" + "=" * 70)
print("SCENARIO 7: Successful Admin Access (All Checks Pass)")
print("=" * 70)
print("Admin accessing admin endpoint with valid token...")
response = requests.get(
    f"{BASE_URL}/api/admin/students",
    headers={"Authorization": f"Bearer {ADMIN_TOKEN}"}
)
print(f"✅ Status: {response.status_code}")
print(f"Response: {response.json()}")

print("\n" + "=" * 70)
print("✅ DEMO COMPLETE!")
print("=" * 70)
print("\n📋 All 7 Scenarios Tested:")
print("  1. Successful request")
print("  2. Blocked IP (Layer 3)")
print("  3. Rate limiting (Layer 4)")
print("  4. Blocked port (Layer 4)")
print("  5. No authentication (Layer 5)")
print("  6. Wrong role (Layer 5)")
print("  7. Successful admin access")
print("\nCheck Wireshark for captured packets!")
print("Look for:")
print("  • HTTP requests and responses")
print("  • Different status codes (200, 401, 403, 429)")
print("  • Authorization headers")
print("  • JSON payloads")