import json

import create_drafts as cd
import pytest
import rules

PROPS = json.loads((cd.HERE.parent / "schemas" / "vipr_unified.schema.json").read_text())["properties"]
CATALOG = cd.load_catalog()
CONN = {"id": 32, "clientAlias": "New_Vipr_Connection", "customResources": [{"id": 5, "name": "Vipr"}]}


class Reply:
    def __init__(self, status, body=None, headers=None):
        self.status_code, self.body, self.headers = status, body, headers or {}

    def json(self):
        if self.body is None:
            raise ValueError("no body")
        return self.body

    text = ""


class Fake:
    """Routes (method, path suffix) to replies and records every call."""

    def __init__(self, routes=None):
        self.headers, self.calls, self.created = {}, [], 0
        self.routes = {("GET", "/workspaces"): [Reply(200, {"data": [{"id": 7, "name": "Main"}]})],
                       ("GET", "/custom-connections/32?expand[]=customResources"): [Reply(200, CONN)],
                       ("POST", "/monitoring-tests/action-validate-recipe"): [Reply(200, {"isValid": True, "errors": []})]}
        self.routes.update(routes or {})

    def request(self, method, url, json=None, timeout=None):
        path = url.split("/public/v2", 1)[1]
        self.calls.append((method, path, json))
        for (m, suffix), replies in self.routes.items():
            if m == method and path.endswith(suffix):
                return replies.pop(0) if len(replies) > 1 else replies[0]
        if method == "POST" and path.endswith("/monitoring-tests"):
            self.created += 1
            return Reply(201, {"testId": 100 + self.created})
        if method == "PUT":
            return Reply(200, {"testId": int(path.split("/")[-2])})
        return Reply(404, {"message": "no route " + path})

    def writes(self, suffix):
        return [c for c in self.calls if c[0] in ("POST", "PUT") and c[1].endswith(suffix)]


@pytest.fixture
def env(monkeypatch, tmp_path):
    monkeypatch.setenv("DRATA_DEPLOY_API_KEY", "deploy-key")
    monkeypatch.setenv("DRATA_CONNECTION_ID", "32")
    monkeypatch.setenv("DRATA_RESOURCE_ID", "5")
    monkeypatch.setattr(cd, "STATE", tmp_path / "drafts.json")
    return ["--state", str(tmp_path / "drafts.json")]


def run(env, fake, *extra):
    return cd.main(env + list(extra), session=fake)


def test_every_catalog_test_becomes_a_valid_recipe_of_the_connection():
    for t in CATALOG:
        recipe = cd.recipe_for(t, "New_Vipr_Connection", "Vipr")
        (provider,) = recipe["providers"]
        (res,) = provider["resources"]
        assert recipe["assertion"] == "nofail" and recipe["allConnections"] is False
        assert provider["provider"] == "New_Vipr_Connection" and res["resource"] == "Vipr"
        assert res["filteringCriteria"] == {"mode": "inclusion", "evaluator": t["filter"]["evaluator"]} and res["evaluator"] == t["condition"]
        assert rules.check(res["evaluator"], PROPS) == [] and len(t["name"]) <= 191


def test_description_carries_the_suggested_controls_and_no_note():
    t = next(t for t in CATALOG if t["id"] == "ignored-have-owner")
    text = cd.description_of(t)
    assert text.startswith(t["description"]) and t["note"] not in text and "Suggested controls: DCF-15; DCF-17; DCF-183 Vulnerability Management" in text
    assert "Name to confirm" not in text and "Suggested controls" not in cd.description_of(dict(t, controls=[], note=None))


def test_one_call_validates_everything_then_creates_every_draft(env):
    fake = Fake()
    assert run(env, fake) == 0
    assert len(fake.writes("/action-validate-recipe")) == len(CATALOG)
    creates = fake.writes("/monitoring-tests")
    first = [c for c in creates if not c[1].endswith("recipe")]
    assert len(first) == len(CATALOG) and all(c[1].startswith("/workspaces/7/") for c in first)
    body = first[0][2]
    assert body["name"] == CATALOG[0]["name"] and body["connectionIds"] == [32] and body["recipe"]["assertion"] == "nofail"
    last_validate = max(i for i, c in enumerate(fake.calls) if c[1].endswith("action-validate-recipe"))
    assert last_validate < min(i for i, c in enumerate(fake.calls) if c in first)
    state = json.loads(open(env[1]).read())
    assert state["workspaceId"] == 7 and set(state["tests"]) == {t["id"] for t in CATALOG}
    assert all(v["testId"] for v in state["tests"].values())


def test_an_invalid_recipe_aborts_before_anything_is_created(env, capsys):
    bad = Reply(200, {"isValid": False, "errors": [{"type": "x", "message": "unknown fact", "location": "providers[0]"}]})
    fake = Fake({("POST", "/monitoring-tests/action-validate-recipe"): [Reply(200, {"isValid": True}), bad]})
    assert run(env, fake) == 2
    assert fake.created == 0 and not [c for c in fake.calls if c[0] == "POST" and c[1].endswith("/monitoring-tests")]
    assert "invalid" in capsys.readouterr().err


def test_dry_run_validates_and_creates_nothing(env):
    fake = Fake()
    assert run(env, fake, "--dry-run") == 0
    assert fake.created == 0 and not [c for c in fake.calls if c[0] == "POST" and c[1].endswith("/monitoring-tests")]


def test_a_second_run_creates_nothing_and_update_replaces_the_logic(env):
    run(env, Fake())
    again = Fake()
    assert run(env, again) == 0 and again.created == 0 and not again.writes("/recipe")
    update = Fake()
    assert run(env, update, "--update") == 0 and update.created == 0 and len(update.writes("/recipe")) == len(CATALOG)


def test_only_limits_the_run_and_rejects_unknown_ids(env):
    fake = Fake()
    assert run(env, fake, "--only", "scan-data-current,host-active") == 0 and fake.created == 2
    assert run(env, Fake(), "--only", "nope") == 2


def test_a_server_error_on_create_is_never_retried_and_blocks_a_blind_rerun(env):
    fake = Fake({("POST", "/workspaces/7/monitoring-tests"): [Reply(503, {"message": "down"})]})
    assert run(env, fake, "--only", "scan-data-current") == 1
    assert len([c for c in fake.calls if c[0] == "POST" and c[1] == "/workspaces/7/monitoring-tests"]) == 1
    again = Fake()
    assert run(env, again, "--only", "scan-data-current") == 1 and again.created == 0
    assert run(env, Fake(), "--only", "scan-data-current", "--retry-uncertain") == 0


def test_the_test_limit_stops_the_run(env):
    fake = Fake({("POST", "/workspaces/7/monitoring-tests"): [Reply(201, {"testId": 1}), Reply(409, {"message": "limit"})]})
    assert run(env, fake) == 1
    assert len([c for c in fake.calls if c[0] == "POST" and c[1] == "/workspaces/7/monitoring-tests"]) == 2


def test_missing_scope_and_entitlement_are_named(env, capsys):
    deny = Fake({("POST", "/monitoring-tests/action-validate-recipe"): [Reply(403, {"message": "Forbidden"})]})
    assert run(env, deny) == 2
    assert "Create Custom Monitor" in capsys.readouterr().err
    assert run(env, Fake({("POST", "/monitoring-tests/action-validate-recipe"): [Reply(402, {})]})) == 2
    assert "entitlement" in capsys.readouterr().err


def test_workspace_id_is_needed_only_when_the_key_sees_several(env, capsys):
    many = Fake({("GET", "/workspaces"): [Reply(200, {"data": [{"id": 1, "name": "a"}, {"id": 2, "name": "b"}]})]})
    assert run(env, many) == 2 and "--workspace-id" in capsys.readouterr().err
    assert run(env, many, "--workspace-id", "2", "--dry-run") == 0


def test_the_resource_id_picks_among_resources_and_must_exist(env, capsys):
    two = Fake({("GET", "/custom-connections/32?expand[]=customResources"):
                [Reply(200, dict(CONN, customResources=[{"id": 5, "name": "A"}, {"id": 6, "name": "B"}]))]})
    assert cd.main(env + ["--dry-run"], session=two) == 0
    assert run(env, Fake(), "--resource-id", "9") == 2 and "one resource" in capsys.readouterr().err


def test_a_missing_key_or_connection_is_a_config_error(monkeypatch, tmp_path, capsys):
    monkeypatch.delenv("DRATA_DEPLOY_API_KEY", raising=False)
    monkeypatch.delenv("DRATA_API_KEY", raising=False)
    monkeypatch.setenv("DRATA_CONNECTION_ID", "32")
    monkeypatch.setattr(cd, "STATE", tmp_path / "d.json")
    assert cd.main(["--state", str(tmp_path / "d.json")], session=Fake()) == 2
    monkeypatch.delenv("DRATA_CONNECTION_ID")
    assert cd.main([], session=Fake()) == 2 and "connection id required" in capsys.readouterr().err


def test_prod_never_takes_the_sandbox_deploy_key_or_workspace(env, monkeypatch, capsys):
    monkeypatch.setenv("DRATA_WORKSPACE_ID", "7")
    monkeypatch.delenv("DRATA_API_KEY_PROD", raising=False)
    assert run(env, Fake(), "--prod", "--dry-run") == 2 and "DRATA_API_KEY_PROD" in capsys.readouterr().err
    monkeypatch.setenv("DRATA_DEPLOY_API_KEY_PROD", "prod-deploy")
    monkeypatch.setenv("DRATA_WORKSPACE_ID_PROD", "9")
    fake = Fake({("GET", "/custom-connections/32?expand[]=customResources"): [Reply(200, CONN)]})
    assert run(env, fake, "--prod", "--dry-run") == 0
    assert fake.headers["Authorization"] == "Bearer prod-deploy"
    assert all("/workspaces/7/" not in path for _, path, _ in fake.calls) and any("/workspaces/9/" in path for _, path, _ in fake.calls)
    sandbox = Fake()
    assert run(env, sandbox, "--dry-run") == 0 and sandbox.headers["Authorization"] == "Bearer deploy-key"
