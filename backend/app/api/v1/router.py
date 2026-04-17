from fastapi import APIRouter
from app.api.v1.endpoints import auth, iocs, samples, campaigns, feeds, alerts, dashboard, attck, reports

api_router = APIRouter(prefix="/api/v1")

api_router.include_router(auth.router)
api_router.include_router(iocs.router)
api_router.include_router(samples.router)
api_router.include_router(campaigns.router)
api_router.include_router(feeds.router)
api_router.include_router(alerts.router)
api_router.include_router(dashboard.router)
api_router.include_router(attck.router)
api_router.include_router(reports.router)
