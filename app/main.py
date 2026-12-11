"""Teaching lab: a tiny demo online shop with a payment page (vulnerable main branch).

All data is fictional. This app is intentionally vulnerable. Run it only on 127.0.0.1.
"""
import hmac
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
VARIANT = "vulnerable-main"
DATABASE_URL = os.environ["DATABASE_URL"]
ADMIN_KEY = os.environ.get("LAB_ADMIN_KEY", "")

# Every asset (payment application and shop notices) lives under one writable volume.
ASSET_ROOT = Path("/srv/assets")
NAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,40}\.[a-z]{2,4}$")

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)


def db():
    return psycopg.connect(DATABASE_URL, autocommit=True)


def bearer(authorization: str | None) -> str:
    if not authorization or not authorization.startswith("Bearer "):
        return ""
    return authorization[len("Bearer "):].strip()


def require_admin(authorization: str | None) -> None:
    key = bearer(authorization)
    if not key or not ADMIN_KEY or not hmac.compare_digest(key, ADMIN_KEY):
        raise HTTPException(status_code=401, detail="authentication_required")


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


def read_asset(sub: str, name: str) -> bytes:
    if not NAME_RE.match(name):
        raise HTTPException(status_code=404, detail="not_found")
    p = ASSET_ROOT / sub / name
    if not p.is_file():
        raise HTTPException(status_code=404, detail="not_found")
    return p.read_bytes()


@app.get("/", response_class=HTMLResponse)
def top():
    try:
        notice = read_asset("content", "notice.txt").decode("utf-8", "replace")
    except HTTPException:
        notice = ""
    return (
        "<!doctype html><html lang=\"ja\"><head><meta charset=\"utf-8\"><title>デモ雑貨店（教材）</title></head>"
        "<body><h1>デモ雑貨店（教材・架空）</h1>"
        f"<p id=\"notice\">{escape(notice)}</p>"
        "<p><a href=\"/checkout\">お支払いへ進む</a></p></body></html>"
    )


@app.get("/checkout", response_class=HTMLResponse)
def checkout():
    return (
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
        "<script src=\"/pay/payment.js\"></script>"
        "</body></html>"
    )


@app.get("/pay/{name}")
def payment_asset(name: str):
    return Response(read_asset("pay", name), media_type="application/javascript")


@app.get("/content/{name}")
def content_asset(name: str):
    return PlainTextResponse(read_asset("content", name).decode("utf-8", "replace"))


@app.post("/api/pay")
def pay(body: Payment):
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
                "INSERT INTO members (full_name, postal_code, address, phone, email, password, birth_date) "
                "VALUES (%s, %s, %s, %s, %s, %s, %s) RETURNING member_id",
                (body.full_name, body.postal_code, body.address, body.phone, body.email, body.password, body.birth_date),
            ).fetchone()
    except psycopg.errors.UniqueViolation:
        raise HTTPException(status_code=409, detail="email_already_registered")
    return {"member_id": row[0]}


@app.post("/api/login")
def login(body: Login):
    with db() as conn:
        row = conn.execute(
            "SELECT member_id FROM members WHERE email = %s AND password = %s",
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
    files = sorted(str(p.relative_to(ASSET_ROOT)) for p in ASSET_ROOT.rglob("*") if p.is_file())
    return {"files": files}


@app.put("/api/admin/assets")
def update_asset(body: AssetUpdate):
    # The maintenance API for shop notices. The admin check used by list_assets was
    # never wired to this handler, and the path is joined as-is under ASSET_ROOT
    # (which also holds the payment application).
    target = ASSET_ROOT / body.path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(body.content, encoding="utf-8")
    return {"status": "updated", "path": body.path}
