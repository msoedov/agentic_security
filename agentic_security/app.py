from .core.app import create_app
from .core.logging import setup_logging
from .middleware.cors import setup_cors
from .middleware.logging import LogNon200ResponsesMiddleware
from .middleware.origin_guard import OriginGuardMiddleware
from .routes import (
    agent_router,
    probe_router,
    proxy_router,
    report_router,
    scan_router,
    static_router,
)

# Create the FastAPI app
app = create_app()

# Setup middleware
app.add_middleware(OriginGuardMiddleware)
setup_cors(app)
app.add_middleware(LogNon200ResponsesMiddleware)

# Setup logging
setup_logging()

# Register routers
app.include_router(static_router)
app.include_router(scan_router)
app.include_router(probe_router)
app.include_router(proxy_router)
app.include_router(report_router)
app.include_router(agent_router)
