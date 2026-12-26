"""Locust load test definition for BANK-SHIELD XDR HTTP API endpoints."""

import os
from locust import HttpUser, between, task


class BankShieldSocUser(HttpUser):
    wait_time = between(0.15, 0.45)

    def on_start(self) -> None:
        token = os.environ.get("LOCUST_BENCH_TOKEN", "")
        self.headers = {"Authorization": f"Bearer {token}"} if token else {}

    @task(3)
    def get_health(self) -> None:
        with self.client.get("/api/v1/system/health", catch_response=True) as r:
            if r.status_code in (200, 429):
                r.success()

    @task(2)
    def get_accounts(self) -> None:
        with self.client.get("/api/v1/accounts?limit=25", headers=self.headers, catch_response=True) as r:
            if r.status_code in (200, 429):
                r.success()

    @task(2)
    def get_alerts(self) -> None:
        with self.client.get("/api/v1/alerts?limit=25", headers=self.headers, catch_response=True) as r:
            if r.status_code in (200, 429):
                r.success()

    @task(1)
    def get_enterprise_summary(self) -> None:
        with self.client.get(
            "/api/v1/command-center/enterprise-summary", headers=self.headers, catch_response=True
        ) as r:
            if r.status_code in (200, 429):
                r.success()
