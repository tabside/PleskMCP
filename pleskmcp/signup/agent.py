"""Public MCP endpoint for AI agents: AI Hosting offer, domain check and order (POST /signup/mcp).

Streamable HTTP without sessions and without SSE, JSON-RPC 2.0, no login. An agent can read the offer,
check a domain and place an order for a customer. The order goes through exactly the same path as the
website form (validation, limits per IP and e-mail, SignupService.submit): it only creates the order and
sends the confirmation mail to the customer. Nothing is billed or reserved until the customer clicks the
link in that mail, so an agent alone can never create costs. The form token is not used here (agents do
not load the form); in its place the per-IP limit for agent orders is stricter.
"""

from __future__ import annotations

import hashlib
import json
import logging
from typing import Any

from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from .. import __version__
from ..auth.login import client_ip
from .clients import ExternalError
from .forms import COUNTRIES, domain_format_ok, normalize_domain, parse_order
from .service import OrderRejected

logger = logging.getLogger(__name__)

PROTOCOL_VERSIONS = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")
DEFAULT_PROTOCOL = "2025-06-18"
MAX_BODY = 32 * 1024
# requests per IP and minute (all methods), agent orders per IP and hour
CALLS_PER_MINUTE = 60
ORDERS_PER_HOUR = 3

READ_ONLY = {"readOnlyHint": True, "openWorldHint": False}


def _tools() -> list[dict[str, Any]]:
    return [
        {
            "name": "get_offer",
            "title": "Angebot AI Hosting",
            "description": "Angebot AI Hosting: Preis pro Jahr inkl. MwSt., Speicher, was enthalten ist, Ablauf der Bestellung, "
            "online bestellbare Domain-Endungen mit Jahrespreis, AGB, und wie bestehende Hosting-Kunden den KI-Zugang verbinden.",
            "inputSchema": {"type": "object", "properties": {}},
            "annotations": READ_ONLY,
        },
        {
            "name": "check_domain",
            "title": "Domain prüfen",
            "description": "Prüft, ob eine neue Domain online bestellbar und frei ist, mit Jahrespreis. Nur nötig, wenn eine neue Domain registriert werden soll.",
            "inputSchema": {
                "type": "object",
                "properties": {"domain": {"type": "string", "description": "Domainname ohne www, z.B. meine-firma.ch"}},
                "required": ["domain"],
            },
            "annotations": READ_ONLY,
        },
        {
            "name": "order_ai_hosting",
            "title": "AI Hosting bestellen",
            "description": "Gibt eine Bestellung für AI Hosting im Namen des Kunden auf. Es entstehen dadurch noch keine Kosten: "
            "Der Kunde erhält eine E-Mail mit einem Bestätigungslink. Erst wenn er diesen anklickt, wird die Bestellung verbindlich "
            "und die Rechnung ausgestellt; nach der Zahlung wird das Hosting freigeschaltet. Nur aufrufen, wenn der Kunde die Bestellung "
            "ausdrücklich will, alle Angaben selbst gemacht hat und den AGB zugestimmt hat (accept_terms). Unbestätigte Bestellungen verfallen.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "domain_mode": {"type": "string", "enum": ["own", "new"], "description": "own = eigene Domain mitbringen, new = neue Domain registrieren (separat nach Preisliste)"},
                    "domain": {"type": "string", "description": "Domainname ohne www"},
                    "company": {"type": "string", "description": "Firma (optional, bei manchen Endungen Pflicht)"},
                    "first_name": {"type": "string"},
                    "last_name": {"type": "string"},
                    "street": {"type": "string", "description": "Strasse und Nr."},
                    "zip": {"type": "string"},
                    "city": {"type": "string"},
                    "country": {"type": "string", "description": "ISO-Code, z.B. CH (Liste in get_offer)"},
                    "email": {"type": "string", "description": "E-Mail des Kunden, an die Bestätigung, Rechnung und Zugangsdaten gehen"},
                    "phone": {"type": "string", "description": "international, z.B. +41 61 123 45 67 (für neue Domains Pflicht)"},
                    "accept_terms": {"type": "boolean", "description": "true nur, wenn der Kunde den AGB ausdrücklich zugestimmt hat"},
                },
                "required": ["domain_mode", "domain", "first_name", "last_name", "street", "zip", "city", "country", "email", "accept_terms"],
            },
            "annotations": {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": True, "openWorldHint": True},
        },
    ]


class AgentMcp:
    def __init__(self, pages):
        self.pages = pages  # SignupPages: service, cfg, limits

    @property
    def service(self):
        return self.pages.service

    @property
    def cfg(self):
        return self.pages.cfg

    @property
    def settings(self):
        return self.pages._settings  # noqa: SLF001

    def endpoint(self) -> str:
        return f"{self.settings.public_base_url}/signup/mcp"

    def server_info(self) -> dict[str, Any]:
        return {"name": "ai-hosting-signup", "title": f"{self.service.price_list.hosting_name} bestellen", "version": __version__}

    def card(self) -> dict[str, Any]:
        return {
            "version": "1.0",
            "protocolVersion": DEFAULT_PROTOCOL,
            "serverInfo": self.server_info(),
            "description": f"Angebot, Domainprüfung und Bestellung für {self.service.price_list.hosting_name}. Ohne Anmeldung; "
            "eine Bestellung wird erst verbindlich, wenn der Kunde den Link in der Bestätigungsmail anklickt.",
            "transport": {"type": "streamable-http", "url": self.endpoint()},
            "authentication": {"required": False},
            "capabilities": {"tools": {"listChanged": False}},
            "tools": [{"name": t["name"], "title": t["title"], "description": t["description"]} for t in _tools()],
        }

    @staticmethod
    def _cors(response: Response) -> Response:
        response.headers["Access-Control-Allow-Origin"] = "*"
        response.headers["Access-Control-Allow-Methods"] = "POST, OPTIONS"
        response.headers["Access-Control-Allow-Headers"] = "Content-Type, Accept, Mcp-Protocol-Version"
        response.headers["Cache-Control"] = "no-store"
        return response

    async def options(self, request: Request) -> Response:
        return self._cors(Response(status_code=204))

    async def get(self, request: Request) -> Response:
        return self._cors(JSONResponse({"error": "Nur POST (MCP Streamable HTTP, ohne SSE)."}, status_code=405))

    async def get_card(self, request: Request) -> Response:
        response = JSONResponse(self.card())
        response.headers["Access-Control-Allow-Origin"] = "*"
        response.headers["Cache-Control"] = "public, max-age=3600"
        return response

    @staticmethod
    def _result(msg_id: Any, result: Any) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": msg_id, "result": result}

    @staticmethod
    def _error(msg_id: Any, code: int, message: str) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": code, "message": message}}

    async def post(self, request: Request) -> Response:
        blocked = self.pages._https_only(request)  # noqa: SLF001
        if blocked:
            return blocked
        ip = client_ip(request)
        if await self.pages._limited(f"agent:{ip}", CALLS_PER_MINUTE, 60):  # noqa: SLF001
            return self._cors(JSONResponse({"error": "Zu viele Anfragen, bitte kurz warten."}, status_code=429))
        body = await request.body()
        if len(body) > MAX_BODY:
            return self._cors(JSONResponse({"error": "Anfrage zu gross."}, status_code=413))
        try:
            msg = json.loads(body or b"null")
        except ValueError:
            return self._cors(JSONResponse(self._error(None, -32700, "Ungültiges JSON."), status_code=400))
        if not isinstance(msg, dict):
            return self._cors(JSONResponse(self._error(None, -32600, "Einzelne JSON-RPC-Nachricht erwartet."), status_code=400))
        method = msg.get("method") if isinstance(msg.get("method"), str) else ""
        params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
        if "id" not in msg or not method:
            return self._cors(Response(status_code=202))  # notification or client response
        msg_id = msg.get("id")

        if method == "initialize":
            asked = params.get("protocolVersion")
            version = asked if asked in PROTOCOL_VERSIONS else DEFAULT_PROTOCOL
            result = {
                "protocolVersion": version,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": self.server_info(),
                "instructions": "Angebot und Bestellung für AI Hosting. Preise inkl. MwSt. Eine Bestellung löst nur eine Bestätigungsmail "
                "an den Kunden aus; verbindlich wird sie erst mit seinem Klick auf den Link. Nur Angaben verwenden, die der Kunde selbst gemacht hat.",
            }
            return self._cors(JSONResponse(self._result(msg_id, result)))
        if method == "ping":
            return self._cors(JSONResponse(self._result(msg_id, {})))
        if method == "tools/list":
            return self._cors(JSONResponse(self._result(msg_id, {"tools": _tools()})))
        if method in ("resources/list", "prompts/list"):
            return self._cors(JSONResponse(self._result(msg_id, {method.split("/")[0]: []})))
        if method == "tools/call":
            name = params.get("name") if isinstance(params.get("name"), str) else ""
            args = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
            return self._cors(JSONResponse(self._result(msg_id, await self._call(name, args, ip))))
        return self._cors(JSONResponse(self._error(msg_id, -32601, f"Unbekannte Methode: {method}")))

    @staticmethod
    def _ok(data: dict[str, Any]) -> dict[str, Any]:
        return {"content": [{"type": "text", "text": json.dumps(data, ensure_ascii=False, indent=1)}], "structuredContent": data, "isError": False}

    @staticmethod
    def _fail(message: str, **extra: Any) -> dict[str, Any]:
        out: dict[str, Any] = {"content": [{"type": "text", "text": message}], "isError": True}
        if extra:
            out["structuredContent"] = {"error": message, **extra}
        return out

    async def _call(self, name: str, args: dict[str, Any], ip: str) -> dict[str, Any]:
        try:
            if name == "get_offer":
                return self._ok(self._offer())
            if name == "check_domain":
                return await self._check(str(args.get("domain") or ""), ip)
            if name == "order_ai_hosting":
                return await self._order(args, ip)
        except Exception:  # noqa: BLE001 - never leak internals to the agent
            logger.exception("agent tool %s failed", name)
            return self._fail("Interner Fehler, bitte später erneut versuchen.")
        return self._fail(f"Unbekanntes Werkzeug: {name}")

    def _offer(self) -> dict[str, Any]:
        pl = self.service.price_list
        return {
            "product": pl.hosting_name,
            "price_per_year": pl.hosting_price,
            "currency": pl.currency,
            "prices_include_vat": True,
            "storage_gb": pl.hosting_storage_gb,
            "billing": "Jahresabo, verlängert sich automatisch, kündbar auf Ende der laufenden Periode. Zahlung per QR-Rechnung oder Kreditkarte.",
            "order_flow": [
                "order_ai_hosting aufrufen (Angaben des Kunden, Zustimmung zu den AGB)",
                "der Kunde bestätigt seine E-Mail-Adresse über den Link in der Bestätigungsmail; vorher ist nichts verbindlich",
                "die Rechnung kommt per E-Mail",
                "nach Zahlungseingang wird das Hosting automatisch freigeschaltet, der Kunde erhält Zugangsdaten und Anleitung für den KI-Zugang",
            ],
            "domain": {
                "own": "eigene Domain mitbringen: bleibt beim bisherigen Anbieter, Nameserver oder A-Record werden nach der Freischaltung umgestellt",
                "new": "neue Domain registrieren: separat nach Preisliste, Inhaber ist der Kunde, Registrierung erst nach Zahlungseingang",
                "new_domains_online": self.cfg.new_domains_enabled,
                "orderable_tlds": [{"tld": t.tld, "price_per_year": t.price_per_year} for t in pl.tlds.values() if t.orderable and t.price_per_year],
            },
            "ai_access": {
                "mcp_url": f"{self.settings.public_base_url}/mcp",
                "auth": "OAuth mit dem Login des Webservers (Hosting-Kunde), nur das eigene Hosting",
                "existing_customers": "Bestehende Hosting-Kunden erhalten den KI-Zugang auf Wunsch ohne neue Bestellung.",
            },
            "countries": [code for code, _ in COUNTRIES],
            "terms_version": self.cfg.terms_version,
            "terms_url": self.cfg.terms_url,
        }

    async def _check(self, raw: str, ip: str) -> dict[str, Any]:
        if await self.pages._limited(f"check:{ip}", 30, 300):  # noqa: SLF001 - same bucket as the website check
            return self._fail("Zu viele Prüfungen, bitte später erneut versuchen.")
        domain = normalize_domain(raw)
        if not domain_format_ok(domain):
            return self._fail("Bitte einen gültigen Domainnamen angeben, z.B. meine-firma.ch.")
        tld = self.service.price_list.tld_for(domain)
        if tld is None or not tld.orderable:
            return self._ok({"domain": domain, "orderable": False, "available": None, "message": "Diese Endung ist online nicht bestellbar, auf Anfrage möglich."})
        if len(domain.split(".")) != len(tld.tld.split(".")) + 1:
            return self._fail("Bitte nur die Hauptdomain angeben, ohne Subdomain.")
        try:
            available, _ = await self.service.check_domain_available(domain)
        except ExternalError as exc:
            logger.warning("agent domain check failed: %s", exc)
            return self._fail("Die Prüfung ist gerade nicht möglich.")
        return self._ok({"domain": domain, "orderable": True, "available": available, "price_per_year": tld.price_per_year, "currency": self.service.price_list.currency, "required_fields": list(tld.owner_fields)})

    async def _order(self, args: dict[str, Any], ip: str) -> dict[str, Any]:
        if args.get("accept_terms") is not True:
            return self._fail("Ohne ausdrückliche Zustimmung des Kunden zu den AGB keine Bestellung.", field="accept_terms", terms_url=self.cfg.terms_url)
        if await self.pages._limited(f"agent-order:{ip}", ORDERS_PER_HOUR, 3600):  # noqa: SLF001
            return self._fail("Zu viele Bestellungen von dieser Adresse. Bitte später erneut versuchen.")
        if await self.pages._limited(f"ip:{ip}", self.cfg.rate_limit_ip, self.cfg.rate_limit_ip_window):  # noqa: SLF001 - same bucket as the form
            return self._fail("Zu viele Bestellungen von dieser Adresse. Bitte später erneut versuchen.")
        form = {k: args.get(k) for k in ("company", "first_name", "last_name", "street", "zip", "city", "country", "email", "phone", "domain_mode", "domain")}
        form["terms"] = True
        data = parse_order(form, self.service.price_list, terms_version=self.cfg.terms_version, new_domains_enabled=self.cfg.new_domains_enabled)
        if not data.ok:
            return self._fail("Angaben unvollständig oder ungültig.", errors=data.errors)
        email_key = hashlib.sha256(data.email.encode()).hexdigest()[:32]
        if await self.pages._limited(f"email:{email_key}", self.cfg.rate_limit_email, self.cfg.rate_limit_email_window):  # noqa: SLF001
            return self._fail("Für diese E-Mail-Adresse liegen bereits mehrere Bestellungen vor. Bitte später erneut versuchen.")
        try:
            order, created = await self.service.submit(data, client_ip=ip)
        except OrderRejected as exc:
            return self._fail(exc.message, field=exc.field, code=exc.code)
        self.service._audit.write("signup_agent_order", order_id=order.id, created=created)  # noqa: SLF001
        confirmed = order.status != "awaiting_confirmation"
        return self._ok(
            {
                "order_id": order.id,
                "domain": order.domain,
                "status": "confirmed" if confirmed else "awaiting_confirmation",
                "next_step": "Die Rechnung kommt per E-Mail." if confirmed else
                f"Der Kunde hat eine E-Mail an {order.email} erhalten und muss den Link darin innert {self.cfg.confirm_ttl_hours} Stunden anklicken. "
                "Erst dann ist die Bestellung verbindlich und die Rechnung wird ausgestellt; ohne Bestätigung verfällt sie ohne Kosten.",
                "price_per_year": self.service.price_list.hosting_price + (data.tld.price_per_year if data.tld and data.tld.price_per_year else 0),
                "currency": self.service.price_list.currency,
            }
        )
