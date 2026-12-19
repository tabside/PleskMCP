"""AccountingBillingClient: same interface as the rebill client, against the Accounting API (after the switch)."""

import json

import anyio
import httpx

from pleskmcp.signup.clients import AccountingBillingClient


def test_subscription_is_created_in_accounting_and_read_like_rebill():
    seen = []
    state = {"created": False}

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["Authorization"] == "Bearer tok"
        body = json.loads(request.content) if request.content else None
        seen.append((request.method, request.url.path, dict(request.url.params), body))
        path = request.url.path
        if request.method == "GET" and path == "/api/v1/recurring-invoices":
            rows = [{"id": "rec-1", "external_ref": "aihosting-1", "is_active": True}] if state["created"] else []
            return httpx.Response(200, json={"data": rows})
        if path == "/api/v1/contacts/upsert":
            return httpx.Response(201, json={"data": {"id": "c-1"}})
        if path == "/api/v1/recurring-invoices/upsert":
            state["created"] = True
            return httpx.Response(201, json={"data": {"id": "rec-1", "external_ref": "aihosting-1"}})
        if path == "/api/v1/recurring-invoices/rec-1/billing":
            return httpx.Response(200, json={"data": {"is_active": True, "next_period_start": "2027-12-19", "invoices": [
                {"id": "inv-1", "number": "RE-1", "issue_date": "2026-12-19", "due_date": "2027-01-18", "payment_status": "sent"},
                {"id": "inv-0", "number": "RE-0", "issue_date": "2026-12-01", "due_date": "2026-12-31", "payment_status": "paid"},
            ]}})
        return httpx.Response(404, json={"message": "unexpected"})

    async def main():
        client = AccountingBillingClient("https://accounting.example.com", "tok", transport=httpx.MockTransport(handler))
        payload = {
            "external_ref": "aihosting-1",
            "contact": {"type": "company", "company_name": "Beispiel AG", "email": "anna@example.com", "address": "Musterstrasse 1", "postcode": "8000", "city": "Zürich", "country_code": "CH"},
            "interval": "yearly", "lead_months": 1, "mwst_type": 0, "title_in_bexio": "AI Hosting", "start_date": "2026-12-19",
            "language": "de", "run_now": True,
            "items": [{"text": "AI Hosting {{year}}/{{nextYear}}", "amount": 1, "unit_price": 60.0}],
        }
        sub, queued, existed = await client.create_subscription(payload)
        assert (queued, existed) == (True, False)
        assert sub["recurring_id"] == "rec-1" and sub["next_period_start"] == "2027-12-19"
        newest = AccountingBillingClient.newest_invoice(sub)
        assert newest["bexio_invoice_id"] == "inv-1" and newest["payment_status"] == "pending"

        contact = next(b for m, p, _, b in seen if p == "/api/v1/contacts/upsert")
        assert contact["type"] == "organization" and contact["name"] == "Beispiel AG" and contact["external_source"] == "aihosting"
        upsert = next(b for m, p, _, b in seen if p == "/api/v1/recurring-invoices/upsert")
        assert upsert["customer_id"] == "c-1" and upsert["run_now"] is True and upsert["lead_months"] == 1
        assert upsert["lines"] == [{"description": "AI Hosting {{year}}/{{nextYear}}", "quantity": "1", "unit_price": "60.0"}]

        again = await client.create_subscription(payload)
        assert again[2] is True
        assert (await client.sync_payments("aihosting-1"))["recurring_id"] == "rec-1"
        await client.aclose()

    anyio.run(main)
