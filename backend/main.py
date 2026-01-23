import json
import os
import time
from functools import lru_cache

import requests
from flask import Flask, jsonify, request
from flask_cors import CORS
from jose import jwt

app = Flask(__name__)

# ====== CONFIG din Environment Variables (Azure App Service -> Configuration) ======
COGNITO_REGION = os.getenv("COGNITO_REGION", "eu-central-1")
COGNITO_USER_POOL_ID = os.getenv("COGNITO_USER_POOL_ID", "")
COGNITO_CLIENT_ID = os.getenv("COGNITO_CLIENT_ID", "")
FRONTEND_ORIGIN = os.getenv("FRONTEND_ORIGIN", "*")  # recomandat: URL-ul Static Web Apps

ISSUER = f"https://cognito-idp.{COGNITO_REGION}.amazonaws.com/{COGNITO_USER_POOL_ID}"
JWKS_URL = f"{ISSUER}/.well-known/jwks.json"

# CORS: pune strict origin-ul frontend-ului tău Azure
CORS(app, resources={r"/api/*": {"origins": FRONTEND_ORIGIN}})


# ====== JWKS cache (ca să nu faci request la fiecare call) ======
@lru_cache(maxsize=1)
def get_jwks_cached():
    jwks = requests.get(JWKS_URL, timeout=10).json()
    return jwks


def get_bearer_token():
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        return None
    return auth.split(" ", 1)[1].strip()


def verify_cognito_jwt(id_token: str) -> dict:
    """
    Verifică semnătura JWT folosind JWKS (kid), plus issuer/audience și exp.
    """
    # header -> kid
    headers = jwt.get_unverified_header(id_token)
    kid = headers.get("kid")
    if not kid:
        raise ValueError("Missing kid")

    jwks = get_jwks_cached()
    key = None
    for k in jwks.get("keys", []):
        if k.get("kid") == kid:
            key = k
            break
    if not key:
        # dacă JWKS s-a rotit, invalidăm cache și încercăm o dată
        get_jwks_cached.cache_clear()
        jwks = get_jwks_cached()
        for k in jwks.get("keys", []):
            if k.get("kid") == kid:
                key = k
                break
    if not key:
        raise ValueError("Public key not found for kid")

    # verify
    claims = jwt.decode(
        id_token,
        key,
        algorithms=["RS256"],
        issuer=ISSUER,
        audience=COGNITO_CLIENT_ID,
        options={
            "verify_aud": True,
            "verify_iss": True,
            "verify_exp": True,
        },
    )
    return claims


def get_role(claims: dict) -> str:
    groups = claims.get("cognito:groups", []) or []
    if "admin" in groups:
        return "admin"
    if "user" in groups:
        return "user"
    return "unknown"


def require_auth():
    token = get_bearer_token()
    if not token:
        return None, (jsonify({"error": "Missing Bearer token"}), 401)

    try:
        claims = verify_cognito_jwt(token)
        return claims, None
    except Exception as e:
        # log simplu (Azure Log Stream / App Insights)
        print("AUTH_FAIL:", str(e))
        return None, (jsonify({"error": "Invalid token"}), 401)


# ====== ENDPOINT cerut: /api/profile ======
@app.route("/api/profile")
def profile():
    claims, err = require_auth()
    if err:
        return err

    role = get_role(claims)

    if role == "admin":
        return jsonify({"role": "admin"})

    if role == "user":
        return jsonify({
            "role": "user",
            "device_id": claims.get("custom:device_id")
        })

    return jsonify({"error": "No role/group assigned"}), 403


# ====== EXEMPLU date (înlocuiești cu DynamoDB / ce ai tu) ======
DATA = [
    {"device_id": "E-001", "value": 10, "ts": "2026-01-23T10:00:00Z"},
    {"device_id": "E-002", "value": 20, "ts": "2026-01-23T10:00:00Z"},
]


# ====== ENDPOINT cerut: /api/data (admin => tot; user => doar device_id) ======
@app.route("/api/data")
def get_data():
    claims, err = require_auth()
    if err:
        return err

    role = get_role(claims)

    if role == "admin":
        return jsonify({"role": "admin", "items": DATA})

    if role == "user":
        device_id = claims.get("custom:device_id")
        if not device_id:
            return jsonify({"error": "Missing custom:device_id"}), 403
        filtered = [x for x in DATA if x.get("device_id") == device_id]
        return jsonify({"role": "user", "device_id": device_id, "items": filtered})

    return jsonify({"error": "No role/group assigned"}), 403


# Healthcheck (util pe Azure)
@app.route("/")
def root():
    return jsonify({"status": "ok"})
