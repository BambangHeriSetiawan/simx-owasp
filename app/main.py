import logging
from collections import OrderedDict
from time import monotonic

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from .checks import run_all_checks
from .config import ROOT
from .models import ScanRequest, ScanResult
from .report import render_json, render_markdown
from .validation import InvalidDomainError, UnsafeTargetError, validate_domain

logger = logging.getLogger(__name__)


def create_app() -> FastAPI:
    app = FastAPI(title="Domain posture check")
    app.mount("/static", StaticFiles(directory=ROOT / "app/static"), name="static")
    templates = Jinja2Templates(directory=ROOT / "app/templates")
    cache: OrderedDict[str, tuple[float, ScanResult]] = OrderedDict()

    @app.middleware("http")
    async def response_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers.update({
            "Content-Security-Policy": "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
            "Referrer-Policy": "no-referrer",
            "Cache-Control": "no-store",
        })
        return response

    async def scan(domain: str, *, reuse: bool = False) -> ScanResult:
        try:
            domain = validate_domain(domain)
            cached = cache.get(domain)
            if reuse and cached and monotonic() < cached[0]:
                return cached[1]
            result = await run_all_checks(domain)
        except InvalidDomainError as exc:
            raise HTTPException(422, str(exc)) from exc
        except UnsafeTargetError as exc:
            raise HTTPException(400, str(exc)) from exc
        except TimeoutError as exc:
            raise HTTPException(504, "The posture check timed out.") from exc
        cache[domain] = (monotonic() + 300, result)
        cache.move_to_end(domain)
        if len(cache) > 100:
            cache.popitem(last=False)
        return result

    @app.get("/", response_class=HTMLResponse)
    async def index(request: Request):
        return templates.TemplateResponse(request=request, name="index.html")

    @app.get("/healthz")
    async def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.post("/api/scan")
    async def scan_api(body: ScanRequest) -> ScanResult:
        return await scan(body.domain)

    def attachment(result: ScanResult, extension: str, content: str, media: str) -> Response:
        name = f"ciso-report-{result.domain}-{result.scanned_at.date().isoformat()}.{extension}"
        return Response(content, media_type=media, headers={
            "Content-Disposition": f'attachment; filename="{name}"',
        })

    @app.get("/api/scan/{domain}/report.md")
    async def markdown_report(domain: str) -> Response:
        result = await scan(domain, reuse=True)
        try:
            content = render_markdown(result)
        except OSError as exc:
            logger.exception("Unable to read the CISO report template")
            raise HTTPException(500, "The CISO report template is unavailable.") from exc
        return attachment(result, "md", content, "text/markdown")

    @app.get("/api/scan/{domain}/report.json")
    async def json_report(domain: str) -> Response:
        result = await scan(domain, reuse=True)
        return attachment(result, "json", render_json(result), "application/json")

    return app


app = create_app()
