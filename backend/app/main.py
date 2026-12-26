
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from app.config import settings
from app.database import SessionLocal, init_db
from app.middleware.security_headers import SecurityHeadersMiddleware
from app.routes import (
    admin,
    auth,
    emails,
    health,
    honeypot,
    policy,
    security_tools,
    vault,
)
from app.services.seed_service import seed


@asynccontextmanager
async def lifespan(_app: FastAPI):
    # Initialize database
    init_db()

    # Seed initial data without exposing credentials in logs
    with SessionLocal() as db:
        seed(db)

    print("Database initialized. Seed check completed.")

    yield


app = FastAPI(
    title="Cipher Mail Server for Intranet",
    version="1.0.0",
    lifespan=lifespan,
    docs_url="/docs" if settings.enable_docs else None,
    redoc_url=None,
    openapi_url="/openapi.json" if settings.enable_docs else None,
)

# Security headers middleware
app.add_middleware(SecurityHeadersMiddleware)

# API routers
app.include_router(health.router)
app.include_router(auth.router)
app.include_router(emails.router)
app.include_router(emails.att_router)
app.include_router(vault.router)
app.include_router(honeypot.router)
app.include_router(admin.router)
app.include_router(policy.router)
app.include_router(security_tools.router)

# Serve only frontend static folders.
# Never expose the storage directory.
for folder in ("css", "js", "img"):
    path = settings.frontend_dir / folder

    if path.is_dir():
        app.mount(
            f"/{folder}",
            StaticFiles(directory=path),
            name=folder,
        )


@app.get("/", include_in_schema=False)
def index():
    return FileResponse(settings.frontend_dir / "index.html")


@app.get("/login.html", include_in_schema=False)
@app.get("/login", include_in_schema=False)
def login_page():
    return FileResponse(settings.frontend_dir / "login.html")


@app.get("/register.html", include_in_schema=False)
@app.get("/register", include_in_schema=False)
def register_page():
    return FileResponse(settings.frontend_dir / "register.html")


@app.get("/dashboard.html", include_in_schema=False)
@app.get("/dashboard", include_in_schema=False)
def dashboard_page():
    return FileResponse(settings.frontend_dir / "dashboard.html")


@app.get("/admin.html", include_in_schema=False)
@app.get("/admin", include_in_schema=False)
def admin_page():
    return FileResponse(settings.frontend_dir / "admin.html")
