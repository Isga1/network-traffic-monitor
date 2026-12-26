"""Browser sessions are independent of enrollment and machine credentials."""

import hashlib
import hmac
import ipaddress
import secrets
import time
from http.cookies import SimpleCookie
from pathlib import Path

from fastapi import APIRouter, Request, Response
from pydantic import BaseModel, Field
from starlette.responses import JSONResponse

from ..http_utils import APIError

COOKIE = "monitor_session"


def password_hash(value, salt=None):
    salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", value.encode(), bytes.fromhex(salt), 600000
    ).hex()
    return salt + ":" + digest


def password_matches(value, stored):
    return hmac.compare_digest(password_hash(value, stored.split(":")[0]), stored)


def initialize_admin(settings, database):
    if not settings.panel_admin_password_file:
        return
    password = (
        Path(settings.panel_admin_password_file).read_text(encoding="utf-8").strip()
    )
    if not 12 <= len(password) <= 1024:
        raise ValueError("管理密码必须为 12–1024 个字符")
    with database.connect() as c:
        old = c.execute("SELECT password_hash FROM panel_admin WHERE id=1").fetchone()
        if not old or not password_matches(password, old[0]):
            c.execute(
                "INSERT OR REPLACE INTO panel_admin VALUES (1,?)",
                (password_hash(password),),
            )
            c.execute("DELETE FROM panel_sessions")


def configured(database):
    with database.connect() as c:
        return c.execute("SELECT 1 FROM panel_admin").fetchone() is not None


def loopback(scope):
    host = (scope.get("client") or ("", 0))[0]
    if host == "testclient":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


class PanelAuthorization:
    def __init__(self, app, database):
        self.app, self.database = app, database

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        path = scope["path"]
        public = path in (
            "/api/v1/auth/status",
            "/api/v1/auth/login",
            "/api/v1/enrollments/exchange",
            "/api/v1/enrollments/identity",
        ) or path.startswith("/api/v1/releases/")
        if not path.startswith("/api/") or public:
            return await self.app(scope, receive, send)
        if not configured(self.database):
            if loopback(scope):
                return await self.app(scope, receive, send)
            return await JSONResponse(
                {
                    "error": {
                        "code": "PANEL_AUTH_NOT_CONFIGURED",
                        "message": "请先配置面板管理认证",
                    }
                },
                503,
            )(scope, receive, send)
        cookies = SimpleCookie()
        try:
            cookies.load(
                dict(scope.get("headers", [])).get(b"cookie", b"").decode("latin1")
            )
        except Exception:
            pass
        value = cookies[COOKIE].value if COOKIE in cookies else ""
        with self.database.connect() as c:
            valid = c.execute(
                "SELECT 1 FROM panel_sessions WHERE token_hash=? AND expires_at>?",
                (hashlib.sha256(value.encode()).hexdigest(), time.time()),
            ).fetchone()
        if not valid:
            return await JSONResponse(
                {"error": {"code": "LOGIN_REQUIRED", "message": "请先登录管理面板"}},
                401,
            )(scope, receive, send)
        return await self.app(scope, receive, send)


class Login(BaseModel):
    password: str = Field(min_length=1, max_length=1024)


def create_auth_router(app):
    router = APIRouter(prefix="/api/v1/auth", tags=["管理登录"])
    db = app.state.database
    attempts = {}

    @router.get("/status")
    def status(request: Request):
        return {
            "required": configured(db) or not loopback(request.scope),
            "configured": configured(db),
        }

    @router.post("/login")
    def login(body: Login, request: Request, response: Response):
        peer = request.client.host if request.client else "unknown"
        now = time.time()
        if len(attempts) > 1024:
            attempts.clear()
        recent = [v for v in attempts.get(peer, []) if v > now - 60]
        if len(recent) >= 5:
            raise APIError(429, "LOGIN_RATE_LIMITED", "登录尝试过多，请稍后重试")
        attempts[peer] = [*recent, now]
        with db.connect() as c:
            row = c.execute(
                "SELECT password_hash FROM panel_admin WHERE id=1"
            ).fetchone()
        if not row or not password_matches(body.password, row[0]):
            raise APIError(401, "LOGIN_FAILED", "密码不正确")
        attempts.pop(peer, None)
        token = secrets.token_urlsafe(32)
        with db.connect() as c:
            c.execute("DELETE FROM panel_sessions WHERE expires_at<=?", (now,))
            c.execute(
                "INSERT INTO panel_sessions VALUES (?,?)",
                (hashlib.sha256(token.encode()).hexdigest(), now + 28800),
            )
        response.set_cookie(
            COOKIE,
            token,
            max_age=28800,
            httponly=True,
            secure=request.url.scheme == "https",
            samesite="strict",
            path="/",
        )
        return {"authenticated": True}

    @router.post("/logout")
    def logout(request: Request, response: Response):
        value = request.cookies.get(COOKIE, "")
        with db.connect() as c:
            c.execute(
                "DELETE FROM panel_sessions WHERE token_hash=?",
                (hashlib.sha256(value.encode()).hexdigest(),),
            )
        response.delete_cookie(COOKIE, path="/")
        return {"authenticated": False}

    return router
