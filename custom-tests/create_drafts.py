#!/usr/bin/env python3
"""Create the catalog's custom tests as drafts through the Drata public API.

A deployment step, run once by a person. The nightly sync never imports or runs it. Drafts do not
run or affect compliance; running, publishing and mapping controls stay in the Drata app.
"""
import argparse
import json
import os
import pathlib
import sys
import time

import requests

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "src"))
from vipr_drata import log  # noqa: E402
from vipr_drata.db.auth import drata_api_key  # noqa: E402
from vipr_drata.db.secrets import ConfigError  # noqa: E402

PLACEHOLDER = "Name to confirm in tenant"
STATE = HERE.parent / "output" / "custom-test-drafts.json"
HINTS = {401: "api key rejected", 402: "tenant lacks the Custom Connections and Tests entitlement",
         403: "api key lacks a scope: needs Create Custom Monitor and List Custom Connections"}
LISTS = ("data", "items", "results", "workspaces")


class Resp:
    def __init__(self, status, body):
        self.status, self.body = status, body

    @property
    def ok(self):
        return self.status is not None and 200 <= self.status < 300

    def message(self):
        b = self.body.get("message") or self.body if isinstance(self.body, dict) else self.body
        return ("%s: %s" % (HINTS[self.status], b if isinstance(b, str) else json.dumps(b)) if self.status in HINTS
                else b if isinstance(b, str) else json.dumps(b))[:300]


class Api:
    def __init__(self, base, key, session=None):
        self.base = base.rstrip("/") + "/public/v2"
        self.session = session or requests.Session()
        self.session.headers.update({"Authorization": "Bearer " + key, "Content-Type": "application/json"})

    def call(self, method, path, body=None):
        for attempt in range(4):
            try:
                r = self.session.request(method, self.base + path, json=body, timeout=(10, 60))
            except requests.RequestException as e:
                return Resp(None, type(e).__name__)
            if r.status_code != 429 or attempt == 3:
                break
            try:
                time.sleep(min(float(r.headers.get("Retry-After")), 30))
            except (TypeError, ValueError):
                time.sleep(2)
        try:
            return Resp(r.status_code, r.json())
        except ValueError:
            return Resp(r.status_code, r.text)


def rows(body):
    if isinstance(body, dict):
        body = next((body[k] for k in LISTS if isinstance(body.get(k), list)), [])
    return [r for r in body if isinstance(r, dict)] if isinstance(body, list) else []


def unwrap(body):
    return body["data"] if isinstance(body, dict) and isinstance(body.get("data"), dict) else body


def load_catalog(only=None, name="catalog.json"):
    tests = json.loads((HERE / name).read_text())
    wanted = {t.strip() for t in only.split(",") if t.strip()} if only else None
    unknown = sorted(wanted - {t["id"] for t in tests}) if wanted else []
    if unknown:
        raise ConfigError("unknown test id(s): " + ", ".join(unknown))
    return [t for t in tests if wanted is None or t["id"] in wanted]


def recipe_for(test, provider, resource):
    return {"assertion": "nofail", "allConnections": False, "providers": [{"provider": provider, "resources": [{
        "resource": resource, "filteringCriteria": {"mode": test["filter"]["mode"], "evaluator": test["filter"]["evaluator"]},
        "evaluator": test["condition"]}]}]}


def description_of(test):
    text = test["description"]
    if test.get("note"):
        text += "\n\n" + test["note"]
    controls = ["%s %s" % (c["id"], c["name"]) if c["name"] != PLACEHOLDER else c["id"] for c in test["controls"]]
    return text + ("\n\nSuggested controls: " + "; ".join(controls) if controls else "")


def resolve_target(api, args):
    workspace = args.workspace_id
    if not workspace:
        r = api.call("GET", "/workspaces")
        if not r.ok:
            raise ConfigError("cannot list workspaces (%s): pass --workspace-id" % r.message())
        found = rows(r.body)
        if len(found) != 1:
            raise ConfigError("pass --workspace-id; workspaces: " + ", ".join("%s=%s" % (w.get("id"), w.get("name")) for w in found))
        workspace = found[0]["id"]
    r = api.call("GET", "/custom-connections/%s?expand[]=customResources" % args.connection_id)
    if not r.ok:
        raise ConfigError("cannot read connection %s (%s %s)" % (args.connection_id, r.status, r.message()))
    conn = unwrap(r.body) if isinstance(unwrap(r.body), dict) else {}
    found = [x for x in conn.get("customResources") or [] if isinstance(x, dict)]
    picked = [x for x in found if str(x.get("id")) == str(args.resource_id)] if args.resource_id else found
    if not conn.get("clientAlias") or len(picked) != 1 or not picked[0].get("name"):
        raise ConfigError("connection %s: need its clientAlias and one resource (pass --resource-id); resources: %s"
                          % (args.connection_id, ", ".join("%s=%s" % (x.get("id"), x.get("name")) for x in found) or "none"))
    return workspace, int(args.connection_id), conn["clientAlias"], picked[0]["name"]


def load_state(path, workspace, connection):
    try:
        data = json.loads(pathlib.Path(path).read_text())
    except (OSError, ValueError):
        data = {}
    if data.get("workspaceId") == workspace and data.get("connectionId") == connection:
        return data
    return {"workspaceId": workspace, "connectionId": connection, "tests": {}}


def save_state(path, state):
    pathlib.Path(path).parent.mkdir(parents=True, exist_ok=True)
    pathlib.Path(path).write_text(json.dumps(state, indent=2, sort_keys=True) + "\n")


def validate_all(api, workspace, recipes):
    bad = 0
    for test_id, recipe in recipes.items():
        r = api.call("POST", "/workspaces/%s/monitoring-tests/action-validate-recipe" % workspace, {"recipe": recipe})
        if not r.ok:
            raise ConfigError("validate %s failed (%s): %s" % (test_id, r.status, r.message()))
        body = unwrap(r.body) if isinstance(r.body, dict) else {}
        if body.get("isValid") is True:
            log.info("drafts", "validated", id=test_id)
            continue
        bad += 1
        for e in (body.get("errors") or [])[:5]:
            log.error("drafts", "invalid", id=test_id, message=(e.get("message") if isinstance(e, dict) else e),
                      location=e.get("location") if isinstance(e, dict) else None)
    return bad


def create_one(api, workspace, connection, test, recipe, known, update):
    known = known or {}
    if known.get("testId") and not update:
        return "exists", known["testId"]
    if known.get("testId"):
        r = api.call("PUT", "/workspaces/%s/monitoring-tests/%s/recipe" % (workspace, known["testId"]),
                     {"recipe": recipe, "connectionIds": [connection]})
        return ("updated", known["testId"]) if r.ok else ("failed", "%s %s" % (r.status, r.message()))
    body = {"name": test["name"], "description": description_of(test), "recipe": recipe, "connectionIds": [connection]}
    r = api.call("POST", "/workspaces/%s/monitoring-tests" % workspace, body)
    if r.ok:
        test_id = unwrap(r.body).get("testId") if isinstance(unwrap(r.body), dict) else None
        return ("created", test_id) if test_id else ("uncertain", "created without a testId in the response")
    if r.status is None or r.status >= 500:
        return "uncertain", "%s %s" % (r.status, r.message())  # the draft may exist; never retried
    return ("limit" if r.status == 409 else "failed"), "%s %s" % (r.status, r.message())


def deploy(api, tests, args):
    workspace, connection, provider, resource = resolve_target(api, args)
    log.info("drafts", "target", tenant="prod" if args.prod else "sandbox", workspace_id=workspace, connection_id=connection,
             provider=provider, resource=resource, tests=len(tests))
    recipes = {t["id"]: recipe_for(t, provider, resource) for t in tests}
    invalid = validate_all(api, workspace, recipes)
    if invalid:
        log.error("drafts", "aborted", invalid=invalid, created=0)
        return 2
    if args.dry_run:
        log.info("drafts", "dry_run", valid=len(recipes), created=0)
        return 0
    state = load_state(args.state, workspace, connection)
    counts = {}
    for test in tests:
        known = state["tests"].get(test["id"]) or {}
        if known.get("uncertain") and not args.retry_uncertain:
            status, detail = "uncertain", "check Monitor for a draft named %r, then rerun with --retry-uncertain" % test["name"]
        else:
            status, detail = create_one(api, workspace, connection, test, recipes[test["id"]], known, args.update)
        counts[status] = counts.get(status, 0) + 1
        if status in ("created", "updated", "exists"):
            state["tests"][test["id"]] = {"testId": detail, "name": test["name"]}
        elif status == "uncertain":
            state["tests"][test["id"]] = {"uncertain": True, "name": test["name"]}
        save_state(args.state, state)
        (log.info if status in ("created", "updated", "exists") else log.warn)("drafts", status, id=test["id"], detail=detail)
        if status == "limit":
            break
    log.info("drafts", "summary", **counts)
    for t in tests:
        log.info("drafts", "map", id=t["id"], name=t["name"], controls=",".join(c["id"] for c in t["controls"]) or "none")
    return 0 if not set(counts) - {"created", "updated", "exists"} else 1


def build_parser():
    env = lambda k: os.getenv(k) or None  # noqa: E731
    p = argparse.ArgumentParser(prog="create_drafts", description=__doc__)
    p.add_argument("--workspace-id", default=None, help="default: DRATA_WORKSPACE_ID (DRATA_WORKSPACE_ID_PROD with --prod), else the only workspace the key can see")
    p.add_argument("--connection-id", help="default: DRATA_CONNECTION_ID, or EVIDENCE_CONNECTION_ID for the evidence catalog")
    p.add_argument("--resource-id", help="default: DRATA_RESOURCE_ID, or EVIDENCE_RESOURCE_ID for the evidence catalog; else the connection's only resource")
    p.add_argument("--only", help="comma-separated catalog ids")
    p.add_argument("--dry-run", action="store_true", help="validate every recipe, create nothing")
    p.add_argument("--update", action="store_true", help="replace the logic of drafts this tool already created")
    p.add_argument("--retry-uncertain", action="store_true", help="create tests whose earlier create timed out")
    p.add_argument("--prod", action="store_true", help="prod tenant: DRATA_DEPLOY_API_KEY_PROD or DRATA_API_KEY_PROD, never the sandbox deploy key")
    p.add_argument("--catalog", default="catalog.json", help="catalog.json (partitions and items) or evidence_catalog.json")
    p.add_argument("--state", default=None, help="default: one state file per catalog")
    return p


def main(argv=None, session=None):
    if not os.getenv("VIPR_DRATA_NO_DOTENV"):
        try:
            from dotenv import find_dotenv, load_dotenv
            load_dotenv(find_dotenv(usecwd=True) or find_dotenv())
        except ImportError:
            pass
    args = build_parser().parse_args(argv)
    if not args.state:
        args.state = str(STATE if args.catalog == "catalog.json" else STATE.with_name("custom-test-drafts-%s.json" % pathlib.Path(args.catalog).stem))
    log.start(path=str(STATE.parent / "_drafts.log"))
    evidence = pathlib.Path(args.catalog).name.startswith("evidence")
    prefix = "EVIDENCE" if evidence else "DRATA"
    args.connection_id = args.connection_id or os.getenv(prefix + "_CONNECTION_ID") or None
    args.resource_id = args.resource_id or os.getenv(prefix + "_RESOURCE_ID") or None
    try:
        if not args.connection_id:
            raise ConfigError("connection id required (--connection-id or %s_CONNECTION_ID)" % prefix)
        main_prod = (os.getenv("DRATA_PROD") or "").strip().lower() in ("1", "true", "yes", "on")
        if evidence and main_prod == args.prod and str(args.connection_id) == os.getenv("DRATA_CONNECTION_ID"):
            raise ConfigError("the evidence tests must go to the evidence connection, not DRATA_CONNECTION_ID")
        args.workspace_id = args.workspace_id or os.getenv("DRATA_WORKSPACE_ID_PROD" if args.prod else "DRATA_WORKSPACE_ID") or None
        key = os.getenv("DRATA_DEPLOY_API_KEY_PROD" if args.prod else "DRATA_DEPLOY_API_KEY") or drata_api_key(args.prod)
        api = Api(os.getenv("DRATA_API_BASE") or "https://public-api.drata.com", key, session)
        return deploy(api, load_catalog(args.only, args.catalog), args)
    except ConfigError as e:
        log.error("drafts", "config.invalid", detail=str(e))
        return 2


if __name__ == "__main__":
    sys.exit(main())
