# app.py - Main Flask application with firewall integration

from flask import Flask, request, jsonify, render_template, redirect, url_for, session
from firewall_middleware import firewall_check, require_role, check_authentication
from data import STUDENTS, ADMIN, SCHEDULES, find_user_by_username
import secrets

app = Flask(__name__)
app.secret_key = secrets.token_hex(16)  # For session management


# ============================================
# FIREWALL MIDDLEWARE - Applied to all requests
# ============================================

@app.before_request
def before_request_firewall():
    """
    Run firewall checks before every request
    Exempt login and public pages from full firewall check
    """
    # Public endpoints that don't need authentication
    public_endpoints = ['login', 'home', 'health', 'static', 'student_dashboard', 'admin_dashboard']

    # Always run Layer 3 and Layer 4 checks for all requests
    result = firewall_check()
    if result:
        return result

    # Layer 5 (authentication/authorization) is checked by the @require_role decorator
    # on protected endpoints, so we don't need to check it here

# ============================================
# PUBLIC ENDPOINTS (No authentication required)
# ============================================

@app.route('/')
def home():
    """Welcome page - accessible to everyone"""
    return render_template('login.html')


@app.route('/health')
def health():
    """Health check endpoint - accessible to everyone"""
    return jsonify({
        "status": "healthy",
        "service": "Student Schedule System",
        "message": "System is operational"
    }), 200

@app.route('/student-dashboard.html')
def student_dashboard():
    """Serve student dashboard HTML"""
    return render_template('student_dashboard.html')


@app.route('/admin-dashboard.html')
def admin_dashboard():
    """Serve admin dashboard HTML"""
    return render_template('admin_dashboard.html')


# ============================================
# LOGIN ENDPOINT
# ============================================

@app.route('/api/login', methods=['POST'])
def login():
    """
    Login endpoint - validates credentials and returns token
    Layer 7: Authentication happens here
    """
    data = request.get_json()
    username = data.get('username')
    password = data.get('password')

    if not username or not password:
        return jsonify({
            "error": "Missing credentials",
            "message": "Username and password required"
        }), 400

    # Find user
    user = find_user_by_username(username)

    if not user:
        print(f"[LOGIN FAILED] User not found: {username}")
        return jsonify({
            "error": "Invalid credentials",
            "message": "Username or password incorrect"
        }), 401

    # Verify password
    if user['password'] != password:
        print(f"[LOGIN FAILED] Wrong password for: {username}")
        return jsonify({
            "error": "Invalid credentials",
            "message": "Username or password incorrect"
        }), 401

    # Login successful
    print(f"[LOGIN SUCCESS] User logged in: {user.get('name', username)}")

    return jsonify({
        "success": True,
        "message": "Login successful",
        "token": user['token'],
        "role": user['role'],
        "name": user.get('name', username)
    }), 200


# ============================================
# STUDENT ENDPOINTS (Require student role)
# ============================================

@app.route('/api/student/profile')
@require_role('student')
def student_profile(user):
    """
    Get student profile - only accessible by students
    Layer 7: Token authentication + role check
    """
    return jsonify({
        "success": True,
        "profile": {
            "id": user['id'],
            "name": user['name'],
            "username": user['username'],
            "role": user['role']
        }
    }), 200


@app.route('/api/student/schedule')
@require_role('student')
def student_schedule(user):
    """
    Get student's own schedule - only accessible by students
    Layer 7: Token authentication + role check
    """
    student_id = user['id']
    schedule = SCHEDULES.get(student_id, [])

    return jsonify({
        "success": True,
        "student": user['name'],
        "schedule": schedule
    }), 200


# ============================================
# ADMIN ENDPOINTS (Require admin role)
# ============================================

@app.route('/api/admin/students')
@require_role('admin')
def admin_get_students(user):
    """
    Get all students - only accessible by admin
    Layer 7: Token authentication + admin role required
    """
    students_list = [
        {
            "id": s['id'],
            "name": s['name'],
            "username": s['username']
        }
        for s in STUDENTS.values()
    ]

    return jsonify({
        "success": True,
        "students": students_list
    }), 200


@app.route('/api/admin/students/<int:student_id>/schedule')
@require_role('admin')
def admin_get_student_schedule(user, student_id):
    """
    Get specific student's schedule - only accessible by admin
    Layer 7: Token authentication + admin role required
    """
    if student_id not in STUDENTS:
        return jsonify({
            "error": "Not found",
            "message": f"Student with ID {student_id} not found"
        }), 404

    student = STUDENTS[student_id]
    schedule = SCHEDULES.get(student_id, [])

    return jsonify({
        "success": True,
        "student": student['name'],
        "schedule": schedule
    }), 200


@app.route('/api/admin/students/<int:student_id>/schedule', methods=['PUT'])
@require_role('admin')
def admin_update_schedule(user, student_id):
    """
    Update student's schedule - only accessible by admin
    Layer 7: Token authentication + admin role required
    """
    if student_id not in STUDENTS:
        return jsonify({
            "error": "Not found",
            "message": f"Student with ID {student_id} not found"
        }), 404

    data = request.get_json()
    new_class = data.get('class')

    if not new_class:
        return jsonify({
            "error": "Bad request",
            "message": "Class data required"
        }), 400

    # Add new class to schedule
    if student_id not in SCHEDULES:
        SCHEDULES[student_id] = []

    SCHEDULES[student_id].append(new_class)

    print(f"[ADMIN ACTION] {user['username']} updated schedule for student {student_id}")

    return jsonify({
        "success": True,
        "message": "Schedule updated successfully",
        "schedule": SCHEDULES[student_id]
    }), 200


@app.route('/api/admin/students/<int:student_id>/schedule', methods=['DELETE'])
@require_role('admin')
def admin_delete_schedule_item(user, student_id):
    """
    Delete a class from student's schedule - only accessible by admin
    Layer 7: Token authentication + admin role required
    """
    if student_id not in STUDENTS:
        return jsonify({
            "error": "Not found",
            "message": f"Student with ID {student_id} not found"
        }), 404

    data = request.get_json()
    class_index = data.get('index')

    if class_index is None:
        return jsonify({
            "error": "Bad request",
            "message": "Class index required"
        }), 400

    if student_id not in SCHEDULES or class_index >= len(SCHEDULES[student_id]):
        return jsonify({
            "error": "Not found",
            "message": "Class not found"
        }), 404

    # Remove class from schedule
    removed_class = SCHEDULES[student_id].pop(class_index)

    print(f"[ADMIN ACTION] {user['username']} deleted class from student {student_id}: {removed_class}")

    return jsonify({
        "success": True,
        "message": "Class removed successfully",
        "removed": removed_class,
        "schedule": SCHEDULES[student_id]
    }), 200


# ============================================
# ERROR HANDLERS
# ============================================

@app.errorhandler(404)
def not_found(error):
    return jsonify({
        "error": "Not Found",
        "message": "The requested endpoint does not exist"
    }), 404


@app.errorhandler(500)
def internal_error(error):
    return jsonify({
        "error": "Internal Server Error",
        "message": "Something went wrong on the server"
    }), 500


# ============================================
# RUN APPLICATION
# ============================================

if __name__ == '__main__':
    print("=" * 60)
    print("🔥 STUDENT SCHEDULE SYSTEM WITH LAYERED FIREWALL")
    print("=" * 60)
    print("\n📋 Test Credentials:")
    print("\nStudents:")
    print("  - Username: alice, Password: password123")
    print("  - Username: bob, Password: password123")
    print("  - Username: charlie, Password: password123")
    print("\nAdmin:")
    print("  - Username: admin, Password: admin123")
    print("\n🛡️  Firewall Layers Active:")
    print("  ✓ Layer 3: Network (IP Filtering)")
    print("  ✓ Layer 4: Transport (Port & Rate Limiting)")
    print("  ✓ Layer 7: Application (Authentication & Authorization)")
    print("\n" + "=" * 60)
    print("🚀 Starting server on http://localhost:5000")
    print("=" * 60 + "\n")

    app.run(debug=True, host='0.0.0.0', port=8080)