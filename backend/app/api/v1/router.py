"""API v1 router aggregator."""

from fastapi import APIRouter

from app.api.v1.accounts import router as accounts_router
from app.api.v1.agents_api import router as agents_router
from app.api.v1.alerts import router as alerts_router
from app.api.v1.beneficiaries import router as beneficiaries_router
from app.api.v1.correlation_api import router as correlation_router
from app.api.v1.customers import router as customers_router
from app.api.v1.detection_rules import router as detection_rules_router
from app.api.v1.distributed_api import router as distributed_router
from app.api.v1.enterprise_api import router as enterprise_router
from app.api.v1.fim_api import router as fim_router
from app.api.v1.forensics_api import router as forensics_router
from app.api.v1.fraud_api import router as fraud_router
from app.api.v1.graph_api import router as graph_router
from app.api.v1.incidents_api import router as incidents_router
from app.api.v1.ledger_api import router as ledger_router
from app.api.v1.resilience_api import router as resilience_router
from app.api.v1.roles import router as roles_router
from app.api.v1.security_analytics_api import router as security_analytics_router
from app.api.v1.security_events import router as security_events_router
from app.api.v1.siem_ops import router as siem_ops_router
from app.api.v1.simulation import router as simulation_router
from app.api.v1.soar_api import router as soar_router
from app.api.v1.system import router as system_router
from app.api.v1.transactions import router as transactions_router
from app.api.v1.users import router as users_router
from app.api.v1.vuln_api import router as vuln_router
from app.auth.router import router as auth_router

api_v1_router = APIRouter(prefix="/api/v1")
api_v1_router.include_router(auth_router)
api_v1_router.include_router(users_router)
api_v1_router.include_router(roles_router)
api_v1_router.include_router(system_router)
api_v1_router.include_router(customers_router)
api_v1_router.include_router(accounts_router)
api_v1_router.include_router(beneficiaries_router)
api_v1_router.include_router(transactions_router)
api_v1_router.include_router(ledger_router)
api_v1_router.include_router(security_events_router)
api_v1_router.include_router(detection_rules_router)
api_v1_router.include_router(alerts_router)
api_v1_router.include_router(siem_ops_router)
api_v1_router.include_router(fraud_router)
api_v1_router.include_router(graph_router)
api_v1_router.include_router(security_analytics_router)
api_v1_router.include_router(agents_router)
api_v1_router.include_router(fim_router)
api_v1_router.include_router(vuln_router)
api_v1_router.include_router(correlation_router)
api_v1_router.include_router(incidents_router)
api_v1_router.include_router(soar_router)
api_v1_router.include_router(forensics_router)
api_v1_router.include_router(simulation_router)
api_v1_router.include_router(enterprise_router)
api_v1_router.include_router(resilience_router)
api_v1_router.include_router(distributed_router)
