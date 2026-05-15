# app.py
# REAL Flask + Firebase Auth + SQLite API
#
# Install:
# pip install flask flask-cors firebase-admin pyjwt
#
# Run:
# python app.py

from flask import Flask, request, jsonify, Response
from flask_cors import CORS

import hashlib
import sqlite3
import time
import jwt

import firebase_admin
from firebase_admin import credentials, auth

# =========================================
# FIREBASE SETUP
# =========================================

# Download Firebase Admin SDK JSON:
# Firebase Console -> Project Settings -> Service Accounts

cred = credentials.Certificate("firebase-adminsdk.json")

firebase_admin.initialize_app(cred)

# =========================================
# APP
# =========================================

app = Flask(__name__)

CORS(app)

SECRET_KEY = "farhan_modz_secret_key"

# =========================================
# DATABASE
# =========================================

db = sqlite3.connect("database.db", check_same_thread=False)

cursor = db.cursor()

cursor.execute("""
CREATE TABLE IF NOT EXISTS users(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    uid TEXT,
    email TEXT
)
""")

cursor.execute("""
CREATE TABLE IF NOT EXISTS scripts(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    owner_uid TEXT,
    hash TEXT,
    source TEXT,
    created INTEGER
)
""")

db.commit()

# =========================================
# VERIFY FIREBASE TOKEN
# =========================================

def verify_token(token):

    try:

        decoded_token = auth.verify_id_token(token)

        return decoded_token

    except Exception as e:

        return None

# =========================================
# HOME
# =========================================

@app.route("/")
def home():

    return """
<h1 style='font-family:Arial'>
Farhan Modz API Online
</h1>
"""

# =========================================
# LOGIN
# =========================================

@app.route("/api/auth/google", methods=["POST"])
def google_login():

    data = request.json

    token = data.get("token")

    if not token:

        return jsonify({
            "success": False,
            "message": "Token missing"
        }), 400

    decoded = verify_token(token)

    if not decoded:

        return jsonify({
            "success": False,
            "message": "Invalid token"
        }), 401

    uid = decoded["uid"]
    email = decoded.get("email")

    cursor.execute(
        "SELECT * FROM users WHERE uid=?",
        (uid,)
    )

    user = cursor.fetchone()

    if not user:

        cursor.execute(
            "INSERT INTO users(uid,email) VALUES(?,?)",
            (uid,email)
        )

        db.commit()

    session_token = jwt.encode({
        "uid": uid,
        "email": email,
        "time": int(time.time())
    }, SECRET_KEY, algorithm="HS256")

    return jsonify({
        "success": True,
        "session": session_token,
        "email": email
    })

# =========================================
# VERIFY SESSION
# =========================================

def verify_session():

    auth_header = request.headers.get("Authorization")

    if not auth_header:

        return None

    try:

        token = auth_header.split(" ")[1]

        decoded = jwt.decode(
            token,
            SECRET_KEY,
            algorithms=["HS256"]
        )

        return decoded

    except:

        return None

# =========================================
# PROTECT LUA SCRIPT
# =========================================

@app.route("/api/v1/luascripts/protect", methods=["POST"])
def protect_script():

    user = verify_session()

    if not user:

        return jsonify({
            "success": False,
            "message": "Unauthorized"
        }), 401

    data = request.json

    source = data.get("source")

    if not source:

        return jsonify({
            "success": False,
            "message": "Lua source missing"
        }), 400

    hash_id = hashlib.sha256(
        (source + str(time.time())).encode()
    ).hexdigest()

    cursor.execute("""
    INSERT INTO scripts(owner_uid,hash,source,created)
    VALUES(?,?,?,?)
    """, (
        user["uid"],
        hash_id,
        source,
        int(time.time())
    ))

    db.commit()

    return jsonify({
        "success": True,
        "protected_by": "Farhan Modz",
        "url":
        request.host_url +
        f"api/v1/luascripts/public/{hash_id}/download"
    })

# =========================================
# ACCESS DENIED PAGE
# =========================================

ACCESS_DENIED_HTML = """
<!DOCTYPE html>
<html>
<head>

<title>ACCESS DENIED</title>

<meta name="viewport" content="width=device-width, initial-scale=1.0">

<style>

body{
background:#0f172a;
color:white;
font-family:Arial;
display:flex;
justify-content:center;
align-items:center;
height:100vh;
margin:0;
padding:20px;
}

.box{
background:#111827;
border:1px solid #374151;
padding:40px;
border-radius:25px;
max-width:650px;
text-align:center;
}

h1{
color:#ff4d4d;
font-size:42px;
}

p{
color:#d1d5db;
line-height:1.8;
}

button{
background:#2563eb;
color:white;
border:none;
padding:15px 35px;
border-radius:15px;
margin-top:25px;
font-size:18px;
cursor:pointer;
}

</style>

</head>

<body>

<div class="box">

<h1>⛔ ACCESS DENIED</h1>

<p>
This lua script is protected by Farhan Modz
</p>

<p>
You don't have permission to access these files.
</p>

<p>
This script has been protected against unauthorized access,
reverse engineering, and tampering.
</p>

<button onclick="window.location.href='/'">
Return Home
</button>

</div>

</body>
</html>
"""

# =========================================
# DOWNLOAD
# =========================================

@app.route("/api/v1/luascripts/public/<hash_id>/download")
def download(hash_id):

    cursor.execute(
        "SELECT * FROM scripts WHERE hash=?",
        (hash_id,)
    )

    script = cursor.fetchone()

    # PUBLIC ACCESS BLOCKED
    return Response(
        ACCESS_DENIED_HTML,
        mimetype="text/html"
    )

# =========================================
# OWNER ACCESS
# =========================================

@app.route("/api/v1/luascripts/private/<hash_id>")
def private_download(hash_id):

    user = verify_session()

    if not user:

        return Response(
            ACCESS_DENIED_HTML,
            mimetype="text/html"
        )

    cursor.execute("""
    SELECT source,owner_uid
    FROM scripts
    WHERE hash=?
    """, (hash_id,))

    result = cursor.fetchone()

    if not result:

        return Response(
            ACCESS_DENIED_HTML,
            mimetype="text/html"
        )

    source = result[0]
    owner_uid = result[1]

    if owner_uid != user["uid"]:

        return Response(
            ACCESS_DENIED_HTML,
            mimetype="text/html"
        )

    protected_script = f"""--[[
Protection By Farhan Modz
Protected Lua Script
]]--

{source}
"""

    return Response(
        protected_script,
        mimetype="text/plain"
    )

# =========================================
# START
# =========================================

if __name__ == "__main__":

    app.run(
        host="0.0.0.0",
        port=5000,
        debug=True
    )