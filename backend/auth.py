import hmac
from urllib.parse import urlsplit

from starlette.responses import JSONResponse


class AgentAuthorization:
    def __init__(self, app, token: str,database=None):
        self.app,self.database,self.token=app,database,token

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http" and scope["path"].startswith("/api/v1"):
            actual = dict(scope.get("headers", [])).get(b"authorization", b"")
            token=self.token
            if self.database:
                with self.database.connect() as connection:
                    row=connection.execute('SELECT token FROM agent_credentials WHERE id=1').fetchone()
                    if row:token=row[0]
            if not hmac.compare_digest(actual, ('Bearer '+token).encode('ascii')):
                response = JSONResponse(status_code=401, content={"error": {"code": "UNAUTHORIZED", "message": "Agent 需要有效的独立令牌"}},
                                        headers={"WWW-Authenticate": "Bearer"})
                return await response(scope, receive, send)
        return await self.app(scope, receive, send)


class SameOriginWrites:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http" and scope["method"] in ("POST", "PUT", "PATCH", "DELETE"):
            headers = dict(scope.get("headers", []))
            origin = headers.get(b"origin")
            if origin:
                try:
                    parsed = urlsplit(origin.decode("ascii"))
                    allowed = parsed.scheme in ("http", "https") and parsed.netloc.lower() == headers.get(b"host", b"").decode("ascii").lower()
                except (ValueError, UnicodeError):
                    allowed = False
                if not allowed:
                    return await JSONResponse(status_code=403, content={"error": {"code": "ORIGIN_NOT_ALLOWED", "message": "拒绝跨来源写入请求"}})(scope, receive, send)
        return await self.app(scope, receive, send)
