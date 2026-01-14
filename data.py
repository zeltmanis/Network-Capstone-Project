# data.py - Student and Admin data with schedules

# Students with credentials and tokens
STUDENTS = {
    1: {
        "id": 1,
        "name": "Alice Johnson",
        "username": "alice",
        "password": "password123",
        "token": "student_alice_token_12345",
        "role": "student"
    },
    2: {
        "id": 2,
        "name": "Bob Smith",
        "username": "bob",
        "password": "password123",
        "token": "student_bob_token_67890",
        "role": "student"
    },
    3: {
        "id": 3,
        "name": "Charlie Brown",
        "username": "charlie",
        "password": "password123",
        "token": "student_charlie_token_11111",
        "role": "student"
    }
}

# Admin credentials
ADMIN = {
    "username": "admin",
    "password": "admin123",
    "token": "admin_secret_token_99999",
    "role": "admin"
}

# Schedules for each student
SCHEDULES = {
    1: [  # Alice's schedule
        {"day": "Monday", "time": "09:00", "class": "Math", "room": "101"},
        {"day": "Tuesday", "time": "10:00", "class": "Python", "room": "203"},
        {"day": "Wednesday", "time": "14:00", "class": "Networking", "room": "305"},
    ],
    2: [  # Bob's schedule
        {"day": "Monday", "time": "11:00", "class": "Science", "room": "102"},
        {"day": "Wednesday", "time": "09:00", "class": "Python", "room": "203"},
        {"day": "Friday", "time": "13:00", "class": "Software Application", "room": "401"},
    ],
    3: [  # Charlie's schedule
        {"day": "Tuesday", "time": "09:00", "class": "Math", "room": "101"},
        {"day": "Thursday", "time": "10:00", "class": "Networking", "room": "305"},
        {"day": "Friday", "time": "15:00", "class": "Science", "room": "102"},
    ]
}


# Helper function to find user by username
def find_user_by_username(username):
    """Find student or admin by username"""
    # Check students
    for student in STUDENTS.values():
        if student["username"] == username:
            return student

    # Check admin
    if ADMIN["username"] == username:
        return ADMIN

    return None


# Helper function to find user by token
def find_user_by_token(token):
    """Find student or admin by token"""
    # Check students
    for student in STUDENTS.values():
        if student["token"] == token:
            return student

    # Check admin
    if ADMIN["token"] == token:
        return ADMIN

    return None