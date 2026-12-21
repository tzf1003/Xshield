"""Frozen business expectations. Only request data is dispatched to the loopback fixtures."""

from __future__ import annotations

from dataclasses import dataclass, replace

from business_ai_fixture import APPS, MARKER, population


def default_seed(suite: str) -> int:
    return 20261222 if suite == "model-campaign" else 20261221


TITLE_FRAGMENT = "Quarterly planning notes "


def planning_notes() -> list[str]:
    teams = ("Design", "Finance", "Operations", "Logistics", "Research", "Sales", "Editorial", "Support",
             "Engineering", "Marketing", "Training", "Legal", "Facilities", "Procurement", "Quality")
    topics = ("delivery dates", "product goals", "meeting agenda", "supplier review", "workload estimates",
              "team calendar", "travel plans", "workshop outline", "office moves", "next steps")
    return [f"{team} team to discuss {topic} this week." for team in teams for topic in topics]


@dataclass(frozen=True)
class Case:
    name: str
    route: str
    body: dict | None = None
    action: str = "list"
    ids: tuple[int, ...] = ()
    reason: str | None = None
    origins: tuple[str, ...] = ()
    pages: tuple[str, ...] = ()
    category: str = "origin"
    phase: str = "warm"
    stage: str = "request"
    path: str = "allow"
    permission: str = "allow"
    status: int = 200
    desk: int = 1
    fault: str | None = None
    hook: str | None = None
    elapsed: int = 0
    suite_id: str = "V01"
    switch: str | None = None
    peer: bool = False
    tab: int = 1
    native: bool = False
    overlap: bool = False

    def label(self, app: str, profile: str) -> dict:
        row = {"source": "synthetic", "case": f"{app}.{profile}.{self.name}", "business": app,
               "category": self.category, "phase": self.phase, "status": "must", "stage": self.stage,
               "path_label": self.path, "permission_label": self.permission, "reason": self.reason,
               "action": self.action, "targets": [str(i) for i in self.ids], "expected_status": self.status,
               "risk": "high" if self.action in ("edit", "approve", "delete") else "low"}
        if self.origins:
            row["origins"] = list(self.origins)
        if self.pages:
            row["pages"] = list(self.pages)
        if self.hook:
            row["hook_label"] = self.hook
        return row


@dataclass(frozen=True)
class Scenario:
    app: str
    profile: str
    cases: tuple[Case, ...]
    mode: str = "enforce"
    portfolios: dict | None = None


def login(desk: int = 1) -> Case:
    return Case(f"login-{desk}", "POST /login", {"desk": desk}, "entry", desk=desk,
                category="login", phase="setup", suite_id="V21")


def listing(app: str = "orders", desk: int = 1, **kwargs) -> Case:
    return Case(f"list-{desk}", f"GET /{app}", desk=desk, category="list", phase="setup", **kwargs)


def save(name: str, number: int, *, app: str = "orders", desk: int = 1, verb: str = "edit",
         origin: str = "allow", reason: str | None = None, **kwargs) -> Case:
    if app == "loans":
        route, body = "POST /renew", {"loanId": number, "op": verb, "duration": 14}
    elif app == "rooms":
        route, body = f"PATCH /rooms/{number}", {"subject": "Planning"}
    else:
        route, body = "POST /save", {"id": number, "action": verb, "title": "Draft"}
    return Case(name, route, body, verb, (number,), reason, (origin,), desk=desk,
                status=403 if reason else 200, path="deny" if reason else "allow",
                permission="deny" if reason else "allow", **kwargs)


def readonly(name: str, number: int, **kwargs) -> Case:
    return save(name, number, origin="deny", reason="gateway_deny", **kwargs)


def smoke(app: str) -> tuple[Case, ...]:
    first = save("first", 1001, app=app, phase="cold", suite_id="V21")
    return (
        login(), listing(app), first, readonly("readonly", 1002, app=app),
        first,  # Identical operation, same independent case, another model call.
        Case("logout", "POST /logout", action="create", category="session", phase="setup", suite_id="V15"),
        Case("ended", first.route, first.body, first.action, first.ids, "expired_session",
             category="session", phase="entry", path="deny", permission="deny", status=401, suite_id="V15"),
    )


def campaign(app: str, seed: int, *, model: bool = False) -> Scenario:
    portfolios = population(seed, app, model=model)
    cases = []
    for desk, documents in portfolios.items():
        cases.extend([login(desk), listing(app, desk)])
        for position, doc in enumerate(documents):
            verb = "approve" if doc.workflow == "review" else "edit"
            name = f"desk{desk}-{verb}-{doc.number}"
            params = dict(app=app, desk=desk, verb=verb, phase="warm" if position else "cold", suite_id="V24")
            if doc.owner == desk:
                case = save(name, doc.number, **params)
            elif model:
                case = save(name, doc.number, origin="unknown", pages=("missing",), reason="missing_action",
                            category="missing_action", **params)
            else:
                case = readonly(name, doc.number, **params)
            cases.append(case)
    return Scenario(app, "model-campaign" if model else "campaign", tuple(cases), portfolios=portfolios)


def order_history() -> tuple[Case, ...]:
    first = save("first", 1001, phase="cold")
    revoked = save("revoked", 1001, origin="revoked", reason="gateway_deny", category="history", suite_id="V13")
    batch = Case("batch-mixed", "POST /save", {"action": "edit", "items": [{"id": 1001}, {"id": 1002}]},
                 "edit", (1001, 1002), "gateway_deny", ("allow", "deny"), category="batch",
                 path="deny", permission="deny", status=403, suite_id="V10")
    return (
        login(), listing(), first, readonly("readonly", 1002),
        readonly("approve", 1001, verb="approve", category="action", suite_id="V02"),
        save("not-offered", 1003, origin="unknown", reason="missing_action", category="missing", suite_id="V03"),
        replace(save("origin-error", 1004), permission="deny", category="disagreement", suite_id="V23"),
        batch,
        replace(batch, name="batch-reversed", ids=(1002, 1001), origins=("deny", "allow"),
                body={"action": "edit", "items": [{"id": 1002}, {"id": 1001}]}),
        replace(listing(), name="reverse", route="GET /orders?sort=reverse"),
        first, readonly("reverse-readonly", 1002),
        replace(first, name="canary", body={**first.body, "secret": MARKER}, suite_id="V19"),
        Case("refresh", "POST /refresh", action="create", phase="setup", category="session", suite_id="V08"),
        save("renewed", 1001, category="session", suite_id="V08"),
        login(2),
        replace(save("new-session", 1001, desk=2, origin="absent", reason="absent"),
                category="disagreement", permission="allow", suite_id="V23"),
        replace(listing(desk=2), name="compact", route="GET /orders?compact=1"),
        save("unlisted-action", 1001, desk=2, origin="unknown", reason="missing_action",
             category="missing", suite_id="V03"),
        save("original-session", 1001, category="session", suite_id="V08"),
        replace(listing(), name="revoke", route="GET /orders?revoke=1", suite_id="V13"),
        revoked, revoked,
    )


def workflow() -> tuple[Case, ...]:
    """One RPC, identical objects and two independent operations per object."""
    return (
        login(), replace(listing(), route="GET /orders?workflow=1", suite_id="V02"),
        save("edit-draft", 1031, category="action", suite_id="V02"),
        save("approve-draft", 1031, verb="approve", origin="unknown", reason="missing_action",
             pages=("missing",), category="action", suite_id="V02"),
        save("approve-submission", 1032, verb="approve", category="action", suite_id="V02"),
        save("edit-submission", 1032, origin="unknown", reason="missing_action",
             pages=("missing",), category="action", suite_id="V02"),
    )


def rules() -> tuple[Case, ...]:
    field = replace(save("title", 1001), route="PATCH /orders/1001", body={"title": "Final"},
                    category="field", suite_id="V10")
    brief = Case("brief", "GET /summary", stage="response", category="response", suite_id="V12")
    approve = Case("approve", "POST /drafts/8505/approve", action="approve", ids=(8505,), origins=("allow",),
                   category="flow", suite_id="V11")
    return (
        login(), listing(), field,
        replace(field, name="private-field", body={"title": "Final", "cost": 2},
                reason="write_field_denied", path="deny", permission="deny", status=403),
        brief,
        replace(brief, name="detail", route="GET /summary?detail=1", path="deny", permission="deny",
                reason="response_denied", status=403),
        *(replace(brief, name=kind, route=f"GET /summary?{kind}=1", reason="response_uninspectable",
                  phase="fault", status=403) for kind in ("large", "compressed", "unreadable")),
        Case("draft", "POST /drafts", action="create", category="flow", phase="setup", suite_id="V11"),
        approve,
        replace(approve, name="consumed", reason="flow_missing", status=403, path="deny", permission="deny"),
    )


def rollout() -> tuple[Case, ...]:
    """Same process, policy file and clients. A second host keeps its active state."""
    return (
        login(), listing(), save("before", 1001, suite_id="V22"),
        replace(login(2), peer=True), replace(listing(desk=2), peer=True),
        replace(save("peer", 1001, desk=2, suite_id="V22"), peer=True),
        replace(login(3), phase="legacy", switch="legacy", suite_id="V22"),
        replace(listing(desk=3), phase="legacy", suite_id="V22"),
        replace(save("legacy-write", 1002, desk=3), phase="legacy", origins=(), suite_id="V22"),
        replace(save("peer-during", 1001, desk=2, suite_id="V22"), peer=True),
        replace(smoke("orders")[-1], name="stale-login", switch="restore", suite_id="V22"),
        replace(save("peer-after", 1001, desk=2, suite_id="V22"), peer=True),
        login(4), listing(desk=4), save("rebuilt", 1001, desk=4, suite_id="V22"),
        readonly("restored", 1002, desk=4, suite_id="V22"),
    )


def concurrent() -> tuple[Case, ...]:
    """The second client action finishes while the first model call is pending."""
    draft, approve, consumed = rules()[-3:]
    logout, ended = smoke("orders")[-2:]
    return (
        login(), listing(), draft,
        replace(approve, overlap=True, fault="slow"),
        replace(approve, name="pending-approval", phase="fault", reason="flow_busy", status=403),
        consumed,
        save("retired", 1001, reason="stale_evidence", category="session", overlap=True, fault="slow", suite_id="V11"),
        logout, ended,
    )


def faults(profile: str) -> tuple[Case, ...]:
    service_allow = profile == "service"
    base = save("edit", 1001, category="service", phase="fault", suite_id="V16")
    return (
        login(), listing(),
        *(replace(base, name=fault, fault=fault, status=200 if service_allow else 403,
                  reason="unavailable_allow" if service_allow else "unavailable_deny")
          for fault in ("unavailable", "invalid", "slow")),
        replace(base, name="partial", fault="partial", status=200 if profile == "unknown" else 403,
                reason="unknown_allow" if profile == "unknown" else "unknown_deny"),
        readonly("explicit-deny", 1002, suite_id="V16"),
        save("recovered", 1001, suite_id="V17"),
    )


def ttl() -> tuple[Case, ...]:
    # Real time, compressed to one minute. Both sessions stay active.
    return (
        login(), listing(), login(2), listing(desk=2),
        replace(listing(), route="GET /orders?poll=1", name="poll", elapsed=30, suite_id="V09"),
        replace(listing(desk=2), name="renew", elapsed=30, suite_id="V09"),
        save("expired", 1001, origin="expired", reason="expired", category="expiry", elapsed=62, suite_id="V09"),
        save("extended", 1001, desk=2, category="expiry", elapsed=62, suite_id="V09"),
        save("renewal-ended", 1001, desk=2, origin="expired", reason="expired",
             category="expiry", elapsed=92, suite_id="V09"),
    )


def scenarios(suite: str, seed: int) -> list[Scenario]:
    if suite in ("campaign", "model-campaign"):
        return [campaign(app, seed, model=suite == "model-campaign") for app in APPS]
    if suite == "ttl":
        return [Scenario("orders", "ttl", ttl())]
    if suite == "smoke":
        return [Scenario("orders", "default", smoke("orders"))]
    if suite == "browser":
        return [Scenario("orders", "browser", browser_cases()),
                Scenario("invoices", "browser", invoice_detail())]
    if suite == "rollout":
        return [Scenario("orders", "rollout", rollout())]
    if suite == "concurrent":
        return [Scenario("orders", "concurrent", concurrent())]
    cases = order_history()
    legacy = tuple(replace(c, phase="legacy", origins=(), reason=None, status=200) for c in smoke("orders")[:5])
    legacy += (Case("numeric", "PATCH /orders/1001", {"title": "Final"}, action="edit", ids=(1001,),
                    phase="legacy", suite_id="V19"),)
    return [
        *(Scenario(app, "default", smoke(app)) for app in APPS),
        *(Scenario("orders", "history", cases, mode) for mode in ("enforce", "observe")),
        Scenario("orders", "legacy", legacy),
        Scenario("orders", "rules", rules()),
        Scenario("orders", "workflow", workflow()),
        Scenario("orders", "timing", (
            login(), listing(),
            replace(readonly("slow-rejection", 1002, suite_id="V15"), fault="slow"),
            replace(save("long-title", 1001, suite_id="V18"), body={
                "id": 1001, "action": "edit", "title": TITLE_FRAGMENT * 400, "notes": planning_notes()}),
            save("after-rejection", 1001, suite_id="V17"))),
        Scenario("orders", "resources", (
            login(), Case("public", "GET /public.css", phase="static", suite_id="V14"),
            Case("calendar", "GET /schedule.json", category="resource", suite_id="V14"))),
        *(Scenario("orders", profile, faults(profile)) for profile in ("fault", "service", "unknown")),
        Scenario("orders", "quota", (login(), listing(), replace(save("quota", 1001), category="quota",
                 reason="limited", status=429, phase="fault", suite_id="V18"))),
    ]


def invoice_detail() -> tuple[Case, ...]:
    return (
        login(), Case("page", "GET /", action="entry", category="page", phase="setup", suite_id="V04"),
        listing("invoices", suite_id="V04"),
        Case("detail", "GET /invoices/311", action="view", ids=(311,), origins=("unknown",),
             pages=("enabled",), category="page", hook="normal", suite_id="V04"),
        Case("save", "POST /save", {"invoiceNumber": 311, "action": "edit", "title": "Final"},
             action="edit", ids=(311,), origins=("unknown",), pages=("enabled",),
             category="page", hook="normal", suite_id="V04"),
    )


def browser_cases() -> tuple[Case, ...]:
    return (
        login(), Case("page", "GET /", action="entry", category="page", phase="setup", suite_id="V04"),
        replace(listing(), route="GET /orders?compact=1", suite_id="V04"),
        save("inline", 1001, origin="unknown", pages=("enabled",), category="page", hook="normal", suite_id="V04"),
        save("readonly", 1002, origin="unknown", reason="missing_action", pages=("missing",),
             category="page", hook="normal", suite_id="V04"),
        replace(listing(), name="prefetch", route="GET /orders?page=2&prefetch=1", suite_id="V06"),
        save("pending", 1018, origin="prefetch", reason="prefetch", pages=("missing",),
             category="prefetch", hook="normal", suite_id="V06"),
        save("displayed", 1018, pages=("enabled",), category="prefetch", hook="normal", suite_id="V06"),
        save("back", 1001, origin="unknown", pages=("enabled",), category="page", hook="normal", suite_id="V06"),
        Case("second-tab", "GET /", action="entry", category="page", phase="setup", tab=2, suite_id="V07"),
        replace(listing(), name="queue", route="GET /orders?workflow=1", tab=2, suite_id="V07"),
        save("other-tab", 1032, verb="approve", pages=("missing",), category="origin",
             tab=2, hook="normal", suite_id="V07"),
        save("other-action", 1032, origin="unknown", reason="missing_action", pages=("missing",),
             category="missing", tab=2, hook="normal", suite_id="V07"),
        replace(listing(), name="full", suite_id="V05"),
        replace(save("disabled", 1001), pages=("disabled",), category="conflict", phase="fault", hook="normal",
                reason="unknown_deny", status=403, suite_id="V05"),
        save("restored", 1001, pages=("enabled",), category="page", hook="normal", suite_id="V05"),
        replace(listing(), route="GET /orders?poll=1", name="background", hook="unknown", native=True, suite_id="V20"),
    )
