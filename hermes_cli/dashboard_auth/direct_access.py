"""Direct Access is authoritative, including when a legacy cookie or bearer is present."""
import os
from typing import Protocol, runtime_checkable

from starlette.concurrency import run_in_threadpool
from starlette.responses import JSONResponse, RedirectResponse

from hermes_cli.dashboard_auth import ProviderError, get_provider
from hermes_cli.dashboard_auth.public_paths import PUBLIC_API_PATHS


def direct_access_enabled() -> bool:
    # health: allow HX002 -- existing host-only Access requirement must survive profile/config changes
    return os.environ.get("HERMES_CLOUDFLARE_ACCESS_DIRECT", "").strip() == "1"


@runtime_checkable
class DirectProvider(Protocol):
    def request_identity_target(self) -> tuple[str, str]: ...
    def verify_request_identity(self, *, headers): ...
    def logout_redirect(self) -> str: ...


async def authenticate(request, call_next):
    path = request.url.path
    if request.method in {"GET", "HEAD"} and (
        path in PUBLIC_API_PATHS or path == "/favicon.ico"
        or path.startswith(("/assets/", "/ds-assets/", "/fonts/", "/fonts-terminal/",
                            "/api/mcp/oauth/callback/"))
    ):
        return await call_next(request)

    provider = get_provider("cloudflare-access")
    if not isinstance(provider, DirectProvider) or not getattr(provider, "supports_request_identity", False):
        return JSONResponse({"detail": "Cloudflare Access verifier unavailable"}, status_code=503)
    origin, host = provider.request_identity_target()
    if [h.lower() for h in request.headers.getlist("host")] != [host]:
        return JSONResponse({"detail": "Unexpected Host"}, status_code=403)
    if request.method not in {"GET", "HEAD", "OPTIONS"} and request.headers.getlist("origin") != [origin]:
        return JSONResponse({"detail": "Cross-origin write rejected"}, status_code=403)
    try:
        session = await run_in_threadpool(provider.verify_request_identity, headers=request.headers)
    except ProviderError:
        return JSONResponse({"detail": "Cloudflare Access verifier unavailable"}, status_code=503)
    if session is None:
        if path.startswith("/api/"):
            return JSONResponse({"error": "unauthenticated", "detail": "Cloudflare Access required",
                                 "login_url": provider.logout_redirect()}, status_code=401)
        return RedirectResponse(provider.logout_redirect(), status_code=302)
    request.state.session = session
    return await call_next(request)
