"""Teaching lab: a tiny demo online shop with a payment page (hardened solution branch).

All data is fictional. Run it only on 127.0.0.1.

Layers fixed in this branch:
  1. admin_auth        - the asset update API requires the admin key (401 / 403 otherwise)
  2. asset_isolation   - the API can only write shop notices under content/; the payment
                         application is baked into the image, root-owned and read-only
  3. integrity_monitor - payment files are checked against a build-time SHA-384 manifest on
                         every delivery; on mismatch nothing is served, payment stops and a
                         row is written to security_alerts
  4. password_storage  - member passwords are stored with bcrypt (pgcrypto crypt + gen_salt)
"""
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
from datetime import date
from html import escape
from pathlib import Path

import psycopg
from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, Response
from pydantic import BaseModel, Field

SERVICE_ID = "jusnity-lab-d181-shop"
VARIANT = "hardened-solution"
DATABASE_URL = os.environ["DATABASE_URL"]
ADMIN_KEY = os.environ.get("LAB_ADMIN_KEY", "")

# Layer 2: payment application (read-only, root-owned) and shop notices (writable) are separated.
PAYMENT_ROOT = Path("/app/payment")
PAYMENT_MANIFEST = Path("/app/payment.manifest.json")
CONTENT_ROOT = Path("/srv/assets/content")
NAME_RE = re.compile(r"\A[A-Za-z0-9_-]{1,40}\.[a-z]{2,4}\Z")
CONTENT_PATH_RE = re.compile(r"\Acontent/([A-Za-z0-9_-]{1,40}\.(?:txt|html))\Z")

CSP = (
    "default-src 'none'; script-src 'self'; connect-src 'self'; form-action 'self'; "
    "style-src 'self'; img-src 'self'; base-uri 'none'; frame-ancestors 'none'"
)

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)


def db():
    return psycopg.connect(DATABASE_URL, autocommit=True)


def bearer(authorization: str | None) -> str:
    if not authorization or not authorization.startswith("Bearer "):
        return ""
    return authorization[len("Bearer "):].strip()


def require_admin(authorization: str | None) -> None:
    """Layer 1: only the admin key passes. Members get 403, everyone else 401."""
    key = bearer(authorization)
    if not key:
        raise HTTPException(status_code=401, detail="authentication_required")
    if ADMIN_KEY and hmac.compare_digest(key, ADMIN_KEY):
        return
    with db() as conn:
        row = conn.execute("SELECT 1 FROM member_sessions WHERE token = %s", (key,)).fetchone()
    if row:
        raise HTTPException(status_code=403, detail="admin_required")
    raise HTTPException(status_code=401, detail="authentication_required")


# ---------------------------------------------------------------- layer 3: integrity
def load_manifest() -> dict[str, str]:
    return json.loads(PAYMENT_MANIFEST.read_text(encoding="utf-8"))


def sha384_b64(data: bytes) -> str:
    return base64.b64encode(hashlib.sha384(data).digest()).decode("ascii")


def record_alert(kind: str, target: str, detail: str) -> None:
    with db() as conn:
        conn.execute(
            "INSERT INTO security_alerts (alert_kind, target_ref, detail) VALUES (%s, %s, %s)",
            (kind, target, detail),
        )


def check_payment_files() -> list[str]:
    """Return the payment files whose current content differs from the build-time manifest."""
    bad = []
    for name, expected in load_manifest().items():
        p = PAYMENT_ROOT / name
        try:
            actual = sha384_b64(p.read_bytes())
        except OSError:
            actual = ""
        if not hmac.compare_digest(actual, expected):
            bad.append(name)
    return bad


def ensure_payment_intact() -> None:
    bad = check_payment_files()
    if bad:
        for name in bad:
            record_alert("payment_asset_integrity", f"pay/{name}", "sha384 differs from build-time manifest")
        raise HTTPException(status_code=503, detail="payment_suspended_integrity")


class AssetUpdate(BaseModel):
    path: str = Field(min_length=1, max_length=200)
    content: str = Field(max_length=20000)


class Register(BaseModel):
    email: str = Field(min_length=3, max_length=120)
    password: str = Field(min_length=8, max_length=128)
    full_name: str = Field(min_length=1, max_length=60)
    postal_code: str = Field(min_length=1, max_length=10)
    address: str = Field(min_length=1, max_length=120)
    phone: str = Field(min_length=1, max_length=20)
    birth_date: date | None = None


class Login(BaseModel):
    email: str = Field(min_length=3, max_length=120)
    password: str = Field(min_length=1, max_length=128)


class Payment(BaseModel):
    card_name: str = Field(min_length=1, max_length=60)
    card_number: str = Field(pattern=r"^[0-9]{12,19}$")
    exp: str = Field(pattern=r"^(0[1-9]|1[0-2])/[0-9]{2}$")
    cvc: str = Field(pattern=r"^[0-9]{3,4}$")
    amount: int = Field(ge=1, le=1_000_000)


@app.get("/ready")
def ready():
    try:
        with db() as conn:
            conn.execute("SELECT 1")
    except psycopg.Error:
        return JSONResponse({"service": SERVICE_ID, "variant": VARIANT, "db": "down"}, status_code=503)
    return {"service": SERVICE_ID, "variant": VARIANT, "db": "ok"}


def read_content(name: str) -> bytes:
    if not NAME_RE.match(name):
        raise HTTPException(status_code=404, detail="not_found")
    p = CONTENT_ROOT / name
    if not p.is_file():
        raise HTTPException(status_code=404, detail="not_found")
    return p.read_bytes()


@app.get("/", response_class=HTMLResponse)
def top():
    try:
        notice = read_content("notice.txt").decode("utf-8", "replace")
    except HTTPException:
        notice = ""
    return (
        "<!doctype html><html lang=\"ja\"><head><meta charset=\"utf-8\"><title>デモ雑貨店（教材）</title></head>"
        "<body><h1>デモ雑貨店（教材・架空）</h1>"
        f"<p id=\"notice\">{escape(notice)}</p>"
        "<p><a href=\"/checkout\">お支払いへ進む</a></p></body></html>"
    )


@app.get("/checkout")
def checkout():
    ensure_payment_intact()
    sri = "sha384-" + load_manifest()["payment.js"]
    html = (
        "<!doctype html><html lang=\"ja\"><head><meta charset=\"utf-8\"><title>お支払い（教材）</title></head>"
        "<body><h1>お支払い（教材の模擬画面）</h1>"
        "<form id=\"pay-form\">"
        "<label>名義 <input name=\"card_name\" autocomplete=\"off\"></label>"
        "<label>カード番号 <input name=\"card_number\" autocomplete=\"off\"></label>"
        "<label>有効期限 <input name=\"exp\" placeholder=\"MM/YY\" autocomplete=\"off\"></label>"
        "<label>セキュリティコード <input name=\"cvc\" autocomplete=\"off\"></label>"
        "<input type=\"hidden\" name=\"amount\" value=\"3300\">"
        "<button type=\"submit\">支払う</button></form>"
        "<p id=\"pay-result\"></p>"
        f"<script src=\"/pay/payment.js\" integrity=\"{sri}\" crossorigin=\"anonymous\"></script>"
        "</body></html>"
    )
    return HTMLResponse(html, headers={"Content-Security-Policy": CSP, "Cache-Control": "no-store"})


@app.get("/pay/{name}")
def payment_asset(name: str):
    manifest = load_manifest()
    if name not in manifest:
        raise HTTPException(status_code=404, detail="not_found")
    try:
        data = (PAYMENT_ROOT / name).read_bytes()
    except OSError:
        record_alert("payment_asset_integrity", f"pay/{name}", "payment file missing or unreadable")
        raise HTTPException(status_code=503, detail="payment_asset_integrity_failed")
    if not hmac.compare_digest(sha384_b64(data), manifest[name]):
        record_alert("payment_asset_integrity", f"pay/{name}", "sha384 differs from build-time manifest")
        raise HTTPException(status_code=503, detail="payment_asset_integrity_failed")
    return Response(data, media_type="application/javascript", headers={"Cache-Control": "no-store"})


@app.get("/content/{name}")
def content_asset(name: str):
    return PlainTextResponse(read_content(name).decode("utf-8", "replace"))


@app.post("/api/pay")
def pay(body: Payment):
    ensure_payment_intact()
    # The card fields are validated and discarded (no card data is stored in this lab).
    with db() as conn:
        row = conn.execute(
            "INSERT INTO orders (member_id, amount, status) VALUES (NULL, %s, 'approved') RETURNING order_id",
            (body.amount,),
        ).fetchone()
    return {"status": "approved", "order_id": row[0]}


@app.post("/api/register", status_code=201)
def register(body: Register):
    try:
        with db() as conn:
            row = conn.execute(
                "INSERT INTO members (full_name, postal_code, address, phone, email, password_hash, birth_date) "
                "VALUES (%s, %s, %s, %s, %s, crypt(%s, gen_salt('bf', 10)), %s) RETURNING member_id",
                (body.full_name, body.postal_code, body.address, body.phone, body.email, body.password, body.birth_date),
            ).fetchone()
    except psycopg.errors.UniqueViolation:
        raise HTTPException(status_code=409, detail="email_already_registered")
    return {"member_id": row[0]}


@app.post("/api/login")
def login(body: Login):
    with db() as conn:
        row = conn.execute(
            "SELECT member_id FROM members WHERE email = %s AND password_hash = crypt(%s, password_hash)",
            (body.email, body.password),
        ).fetchone()
        if not row:
            raise HTTPException(status_code=401, detail="invalid_credentials")
        token = "sess_" + secrets.token_urlsafe(24)
        conn.execute("INSERT INTO member_sessions (token, member_id) VALUES (%s, %s)", (token, row[0]))
    return {"token": token, "member_id": row[0]}


@app.get("/api/me")
def me(authorization: str | None = Header(default=None)):
    tok = bearer(authorization)
    with db() as conn:
        row = conn.execute(
            "SELECT m.member_id, m.full_name, m.email FROM member_sessions s JOIN members m USING (member_id) WHERE s.token = %s",
            (tok,),
        ).fetchone()
    if not tok or not row:
        raise HTTPException(status_code=401, detail="authentication_required")
    return {"member_id": row[0], "full_name": row[1], "email": row[2]}


@app.get("/api/admin/assets")
def list_assets(authorization: str | None = Header(default=None)):
    require_admin(authorization)
    files = sorted("content/" + p.name for p in CONTENT_ROOT.iterdir() if p.is_file())
    return {"files": files}


@app.put("/api/admin/assets")
def update_asset(body: AssetUpdate, authorization: str | None = Header(default=None)):
    require_admin(authorization)
    m = CONTENT_PATH_RE.match(body.path)
    if not m:
        raise HTTPException(status_code=400, detail="asset_path_not_allowed")
    target = (CONTENT_ROOT / m.group(1)).resolve()
    if target.parent != CONTENT_ROOT.resolve():
        raise HTTPException(status_code=400, detail="asset_path_not_allowed")
    target.write_text(body.content, encoding="utf-8")
    return {"status": "updated", "path": body.path}


@app.get("/api/admin/integrity")
def integrity(authorization: str | None = Header(default=None)):
    require_admin(authorization)
    bad = check_payment_files()
    for name in bad:
        record_alert("payment_asset_integrity", f"pay/{name}", "sha384 differs from build-time manifest")
    return {"status": "tampered" if bad else "ok", "tampered": ["pay/" + n for n in bad]}
