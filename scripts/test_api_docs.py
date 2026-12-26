#!/usr/bin/env python3
"""Verify the documented API contract and run selected Bash examples against fixtures."""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import unittest
from urllib.parse import unquote

from jsonschema import Draft202012Validator
import yaml

from build_api_docs import ASSETS, MARKDOWN, ROOT, ContractLoader, operations, render_page, verify_routes


REVISION = "ab" * 32
OFFICE_PLAN = {"profile": "main", "gateways": ["gateway-a", "gateway-b"]}
BASH = shutil.which("bash") or "bash"
REQUEST_LINE = re.compile(r"\b(qapi|qpanel)\s+(GET|POST|PUT|DELETE)\s+([^\s\\]+)")
BODY_OPTION = re.compile(r"(?<!\S)(?:--json|--data(?:-binary|-raw|-urlencode)?|--upload-file|-d|-T)(?=\s|=)")


class ApiDocsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.spec = yaml.load((ASSETS / "openapi.yaml").read_text(encoding="utf-8"), Loader=ContractLoader)
        cls.methods = operations(cls.spec)

    def dereference(self, node):
        if "$ref" not in node:
            return node
        value = self.spec
        for token in node["$ref"].removeprefix("#/").split("/"):
            value = value[token.replace("~1", "/").replace("~0", "~")]
        return value

    def validator(self, schema):
        return Draft202012Validator({"components": self.spec["components"], **schema})

    def check_content_examples(self, content):
        for media, definition in content.items():
            if media != "application/json" or "schema" not in definition:
                continue
            validator = self.validator(definition["schema"])
            if "example" in definition:
                validator.validate(definition["example"])
            for example in definition.get("examples", {}).values():
                if "value" in example:
                    validator.validate(example["value"])

    def operation_example(self, verb, path):
        operation = self.methods[verb, path]
        alias = operation.get("x-qeli-alias-for")
        original = self.methods[verb, alias] if alias else operation
        return original["x-qeli-examples"], alias

    def test_both_portal_languages_render(self):
        for language in ("en", "ru"):
            with self.subTest(language=language):
                html = render_page(self.spec, language, "test")
                self.assertIn('id="get-api-clients"', html)
                self.assertIn("restart_id", html)
                self.assertIn('id="post-api-statistics-settings"', html)
                self.assertIn('id="get-api-statistics-users"', html)
                self.assertIn('id="get-api-statistics-users-export"', html)
                self.assertIn('id="get-api-server-restart-advisory"', html)

    def test_backup_statistics_is_opt_in_and_inspection_is_distinct(self):
        for root in ("/api", "/api/v1"):
            download = self.methods["get", root + "/backup"]
            restore = self.methods["post", root + "/restore"]
            for operation, names in ((download, {"statistics"}), (restore, {"exact", "inspect", "statistics"})):
                params = {p["name"]: p for p in operation["parameters"]}
                self.assertEqual(set(params), names)
                for param in params.values():
                    self.assertFalse(param["required"])
                    self.assertFalse(param["schema"]["default"])
            response = self.dereference(restore["responses"]["200"])
            schema = self.validator(response["content"]["application/json"]["schema"])
            schema.validate({"ok": True, "has_statistics": True})
            schema.validate({"ok": True, "message": "restored", "restart_required": True,
                             "statistics_restored": False, "rollback_snapshot": "previous.tgz"})
            self.assertFalse(schema.is_valid({"ok": True}))
            self.assertFalse(schema.is_valid({"ok": True, "has_statistics": True, "message": "restored",
                                              "restart_required": True, "statistics_restored": True,
                                              "rollback_snapshot": "previous.tgz"}))

    def test_statistics_server_filtering_and_expired_snapshots(self):
        for prefix in ("/api", "/api/v1"):
            op = self.methods["get", prefix + "/statistics/sessions/{username}"]
            params = {p["name"]: p["schema"] for p in op["parameters"]}
            self.assertEqual(params["profile"]["type"], "string")
            self.assertEqual(params["duration"]["enum"], ["all", "short", "medium", "long"])
            self.assertEqual(params["sort"]["enum"], ["newest", "oldest", "duration", "traffic"])
            props = op["responses"]["200"]["content"]["application/json"]["schema"]["properties"]
            self.assertTrue({"profiles", "matching_count", "duration_secs"} <= props.keys())
            for suffix in ("users", "users/export"):
                response = self.methods["get", prefix + "/statistics/" + suffix]["responses"]["200"]
                props = response["content"]["application/json"]["schema"]["properties"]
                self.assertEqual(props["snapshot_expired"]["type"], "boolean")

    def test_statistics_filters_and_quality_are_consistent(self):
        for prefix in ("/api", "/api/v1"):
            base = prefix + "/statistics/"
            for suffix in ("profiles", "users", "sessions/{username}"):
                op = self.methods["get", base + suffix]
                props = op["responses"]["200"]["content"]["application/json"]["schema"]["properties"]
                self.assertEqual(props["session_quality"]["$ref"], "#/components/schemas/SessionHistoryQuality")
                self.assertEqual(props["capacity_eviction"]["$ref"], "#/components/schemas/StatisticsCapacityEviction")
            sessions = self.methods["get", base + "sessions/{username}"]
            offset = next(p for p in sessions["parameters"] if p["name"] == "offset")
            self.assertEqual(offset["schema"]["maximum"], 100000)
            for suffix in ("users", "users/export"):
                params = self.methods["get", base + suffix]["parameters"]
                search = next(p for p in params if p["name"] == "search")
                self.assertEqual(search["schema"]["maxLength"], 256)
                self.assertIn("Unicode", search["description"])

    def test_statistics_settings_and_history_contract(self):
        op = self.methods["post", "/api/statistics/settings"]
        revision = next(p for p in op["parameters"] if p["name"] == "X-Qeli-Revision")
        self.assertTrue(revision["required"])
        for language in ("requestEn", "requestRu"):
            self.assertIn('X-Qeli-Revision: $rev', op["x-qeli-examples"][language])
        history = self.methods["get", "/api/statistics/sessions/{username}"]
        period = next(p for p in history["parameters"] if p["name"] == "days")
        self.assertEqual(period["schema"]["maximum"], 730)
        for path in ("/api/statistics/settings", "/api/statistics/sessions/{username}"):
            schema = self.methods["get", path]["responses"]["200"]["content"]["application/json"]["schema"]
            self.assertIn("session_quality", schema["properties"])
        maximum = self.spec["components"]["schemas"]["StatisticsSettings"]["properties"]["max_mib"]
        self.assertEqual((maximum["minimum"], maximum["maximum"]), (16, 4096))
        overview = self.methods["get", "/api/statistics/users"]
        params = {p["name"]: p["schema"] for p in overview["parameters"]}
        self.assertEqual(params["days"]["maximum"], 730)
        self.assertEqual(params["limit"]["maximum"], 100)
        self.assertIn("month", params)
        props = overview["responses"]["200"]["content"]["application/json"]["schema"]["properties"]
        self.assertEqual(props["rows"]["maxItems"], 100)
        self.assertEqual(props["chart"]["properties"]["points"]["maxItems"], 100)
        self.assertIn("capacity_eviction", props)
        self.assertTrue({"from","to","selected","mode","group","chart_group"} <= params.keys())
        self.assertEqual(params["mode"]["enum"],["users","periods","user_periods"])
        self.assertEqual(props["report"]["properties"]["bucket"]["enum"],["hour","day","week","month"])
        export = self.methods["get", "/api/statistics/users/export"]
        export_props = export["responses"]["200"]["content"]["application/json"]["schema"]["properties"]
        self.assertEqual(export_props["rows"]["maximum"],100000)
        self.assertEqual(export_props["csv"]["maxLength"],16777216)
        for suffix in ("users", "users/export", "profiles", "profiles/export", "sessions/{username}"):
            path = "/api/v1/statistics/" + suffix
            public = self.methods["get", path]
            panel = self.methods["get", path.replace("/v1", "")]
            self.assertEqual(panel["x-qeli-alias-for"], path)
            self.assertEqual(public["parameters"], panel["parameters"])
            self.assertIn("403", public["responses"])
        profiles = self.methods["get", "/api/v1/statistics/profiles"]
        filters = {p["name"]: p["schema"] for p in profiles["parameters"]}
        self.assertIn("profile", filters)
        self.assertEqual(filters["mode"]["enum"], ["profiles", "periods", "sessions"])
        self.assertEqual(filters["limit"]["maximum"], 100)
        advisory = self.methods["get", "/api/server/restart-advisory"]["responses"]["200"]["content"]["application/json"]["schema"]
        self.assertTrue({"checked_at", "cached", "retry_after_secs"} <= advisory["properties"].keys())

    def test_routes_examples_and_schemas(self):
        verify_routes(self.spec)
        shell = []
        for (verb, path), op in self.methods.items():
            examples, alias = self.operation_example(verb, path)
            addon = "/api/v1" if path.startswith("/api/v1/") else "/api"
            verb_pattern = re.sub(r"\\\{[^}]+\\\}", "[^/]+", re.escape(path.removeprefix(addon)))
            for label in ("requestEn", "requestRu"):
                with self.subTest(path=path, verb=verb, example=label):
                    command = examples[label]
                    if alias:
                        command = re.sub(r"\bqapi (?=GET|POST|PUT|DELETE)", "qpanel ", command)
                    shell.append(command)
                    self.assertTrue(any(
                        wrapper == ("qapi" if addon == "/api/v1" else "qpanel")
                        and method.lower() == verb
                        and re.fullmatch(verb_pattern, unquote(url.strip("'\"").split("?")[0]))
                        for wrapper, method, url in REQUEST_LINE.findall(command)
                    ), "Request should address the documented method")
                    if "requestBody" in op:
                        body = self.dereference(op["requestBody"])
                        if body.get("required"):
                            self.assertRegex(command, BODY_OPTION, "The request must send its body")
                        schema = body["content"].get("application/json", {}).get("schema")
                        if schema:
                            validator = self.validator(schema)
                            for literal in re.findall(r"--json\s+'([^']*)'", command):
                                validator.validate(json.loads(literal))
            with self.subTest(path=path, verb=verb, part="responses"):
                response_schemas = {
                    status: self.dereference(response).get("content", {}).get("application/json", {}).get("schema")
                    for status, response in op["responses"].items()
                }
                if examples["responseLanguage"] == "json":
                    schema = response_schemas.get("200")
                    self.assertIsNotNone(schema, "JSON responses must declare a schema")
                    self.validator(schema).validate(json.loads(examples["response"]))
                for extra in examples.get("additionalResponses", []):
                    if extra["language"] != "json":
                        continue
                    payload = json.loads(extra["value"])
                    schemas = [response_schemas.get(str(extra["status"]))] if "status" in extra else response_schemas.values()
                    self.assertTrue(any(
                        schema is not None and self.validator(schema).is_valid(payload) for schema in schemas
                    ), "Alternate JSON response must match a documented status and schema")
            with self.subTest(path=path, verb=verb, part="OpenAPI examples"):
                if "requestBody" in op:
                    self.check_content_examples(self.dereference(op["requestBody"])["content"])
                for param in op.get("parameters", []):
                    if "example" in param:
                        self.validator(param["schema"]).validate(param["example"])
        for name, response in self.spec["components"]["responses"].items():
            with self.subTest(response=name):
                self.check_content_examples(response.get("content", {}))
        for guide in self.spec["x-qeli-guide"].values():
            shell += [token.content for token in MARKDOWN.parse(guide["usage"])
                      if token.type == "fence" and token.info == "bash"]
        result = subprocess.run(
            [BASH, "--noprofile", "--norc", "-n"], input="\n\n".join(shell) + "\n",
            capture_output=True, encoding="utf-8", timeout=15,
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_kind_table_matches_handlers(self):
        web = ROOT / "qeli/src/web"
        runtime = {
            kind for file in [*web.rglob("*.rs"), ROOT / "qeli/src/server/statistics.rs"]
            for kind in re.findall(r'"kind":\s*"([^"]+)"', file.read_text(encoding="utf-8"))
        }
        self.assertTrue(runtime)
        for lang, guide in self.spec["x-qeli-guide"].items():
            with self.subTest(language=lang):
                documented = re.findall(r"^\| `([^\x60]+)` \| \d{3}\b", guide["usage"], re.M)
                self.assertCountEqual(documented, runtime)

    def test_transport_health_distinguishes_recent_drops_from_current_session_totals(self):
        for path in ("/api/v1/transport/health", "/api/transport/health"):
            with self.subTest(path=path):
                op = self.methods["get", path]
                response = self.dereference(op["responses"]["200"])
                validator = self.validator(response["content"]["application/json"]["schema"])
                examples, _ = self.operation_example("get", path)
                sample = json.loads(examples["response"])
                for entry in (sample["summary"], sample["profiles"][0]):
                    self.assertIn("dropped_last_60s", entry)
                    entry["dropped"] = 81
                    for count in (None, 0, 3):
                        entry["dropped_last_60s"] = count
                        validator.validate(sample)
                    for invalid in (-1, "3"):
                        entry["dropped_last_60s"] = invalid
                        self.assertFalse(validator.is_valid(sample))
                    entry["dropped_last_60s"] = 0

    def test_profile_status_api_exposes_live_and_saved_settings(self):
        for prefix in ("/api", "/api/v1"):
            for suffix in ("/status", "/transport/health"):
                with self.subTest(prefix=prefix, suffix=suffix):
                    endpoint = prefix + suffix
                    operation = self.methods["get", endpoint]
                    definition = self.dereference(operation["responses"]["200"])
                    schema = definition["content"]["application/json"]["schema"]
                    response = json.loads(self.operation_example("get", endpoint)[0]["response"])
                    row = response["profiles"][0]
                    self.assertEqual(row["settings_source"], "running")
                    self.assertIs(row["runtime_available"], True)
                    self.assertIs(row["pending_restart"], False)
                    validator = self.validator(schema)
                    validator.validate(response)
                    row.update(settings_source="saved", runtime_available=False, pending_restart=None)
                    validator.validate(response)
                    if suffix == "/transport/health":
                        row.update(saved_enabled=True, pending_restart=True,
                                   saved_settings={"dns": {"port": 53}, "roaming": {"enabled": False}})
                        validator.validate(response)
                        row["saved_settings"] = {"private_key": "must not be a public field"}
                        self.assertFalse(validator.is_valid(response))
                        row["saved_settings"] = None
                        row["packet_path"]["buffers"][0]["receive_normalized_bytes"] = None
                        validator.validate(response)
                        row["packet_path"]["buffers"][0]["receive_normalized_bytes"] = -1
                        self.assertFalse(validator.is_valid(response))
                        row["packet_path"] = None
                    row["pending_restart"] = "unknown"
                    self.assertFalse(validator.is_valid(response))
                    row["pending_restart"] = None
                    row["settings_source"] = "unknown"
                    self.assertFalse(validator.is_valid(response))

    def test_ip_reservation_write_contract_requires_both_revisions(self):
        route = self.methods["put", "/api/users/{username}/ip-reservations"]
        self.assertNotIn(("put", "/api/v1/users/{username}/ip-reservations"), self.methods)
        schema = route["requestBody"]["content"]["application/json"]["schema"]
        validator = self.validator(schema)
        body = {
            "expected_revision": REVISION,
            "expected_user_revision": "a" * 64,
            "edits": [
                {"profile": "main", "family": "ipv4", "address": "10.77.0.5"},
                {"profile": "main", "family": "ipv6", "address": None},
            ],
        }
        validator.validate(body)
        for field in ("expected_revision", "expected_user_revision", "edits"):
            self.assertFalse(validator.is_valid({key: value for key, value in body.items() if key != field}))
        self.assertFalse(validator.is_valid({**body, "edits": []}))
        self.assertFalse(validator.is_valid({**body, "edits": [{"profile": "main", "family": "ipv6"}]}))
        response = self.dereference(route["responses"]["200"])
        reply = self.validator(response["content"]["application/json"]["schema"])
        for applied, requires_restart in ((True, False), (True, True), (False, True)):
            reply.validate({"ok": True, "applied": applied, "changed": True,
                            "requires_restart": requires_restart, "revision": REVISION})
        reply.validate({"ok": False, "kind": "config_conflict", "error": "Configuration changed"})

    def test_transport_routes_document_session_ids_and_typed_request_errors(self):
        response = self.dereference(self.methods["get", "/api/clients"]["responses"]["200"])
        schema = response["content"]["application/json"]["schema"]["oneOf"][0]
        session_id = schema["properties"]["clients"]["items"]["properties"]["session_id"]
        validator = self.validator(session_id)
        validator.validate("18446744073709551615")
        self.assertFalse(validator.is_valid(480))
        for prefix, status in (("/api", "429"), ("/api/v1", "503")):
            for action in ("preview", "apply"):
                method = self.methods["post", f"{prefix}/transport/office-routes/{action}"]
                self.assertTrue({"400", "401", "403", "413", "415", "422", status} <= method["responses"].keys())

    def test_webhook_event_contract(self):
        source = (ROOT / "qeli/src/server/notify.rs").read_text(encoding="utf-8")
        event_ids = source.split("fn id(self)", 1)[1].split("fn title(self)", 1)[0]
        events = set(re.findall(r'Event::\w+ => "([^"]+)"', event_ids))
        self.assertTrue(events)
        webhook = self.spec["webhooks"]["notification"]["post"]["requestBody"]["content"]["application/json"]
        self.check_content_examples({"application/json": webhook})
        declared = self.dereference(webhook["schema"])["properties"]["event"]["enum"]
        self.assertCountEqual(declared, events | {"test", "log_entry"})
        event_settings = self.spec["components"]["schemas"]["NotificationEvents"]["properties"]
        self.assertEqual(set(event_settings), {f"on_{event}" for event in events})
        self.assertIs(event_settings["on_access_revoked"]["default"], False)
        validator = self.validator(webhook["schema"])
        payload = {"server": "test", "text": "test", "ts": 1796724000}
        for event in events:
            with self.subTest(event=event):
                validator.validate({**payload, "event": event, "detail": "fixture"})
                self.assertFalse(validator.is_valid({**payload, "event": event}))
        validator.validate({**payload, "event": "test"})
        entry = {**payload, "event": "log_entry", "detail": "timeout", "level": "WARN", "target": "qeli::fixture"}
        validator.validate(entry)
        self.assertFalse(validator.is_valid({key: value for key, value in entry.items() if key != "level"}))
        for guide in self.spec["x-qeli-guide"].values():
            webhook_text = next(line for line in guide["models"].splitlines() if 'event:"test"' in line)
            self.assertTrue(all(f"`{event}`" in webhook_text for event in events))

    def run_example(self, command, fixture, reply, status):
        env = dict(os.environ, QELI_DOC_REPLY=json.dumps(reply), QELI_DOC_HTTP_EXIT=str(status))
        return subprocess.run(
            [BASH, "--noprofile", "--norc", "-s"], input=fixture + "\n" + command + "\n",
            capture_output=True, encoding="utf-8", env=env, timeout=15,
        )

    def test_readiness_example_reports_failure(self):
        fixture = """
qapi() {
  printf '%s\\n' "$QELI_DOC_REPLY"
  return "$QELI_DOC_HTTP_EXIT"
}
"""
        for lang, guide in self.spec["x-qeli-guide"].items():
            command, = [line.strip() for line in guide["usage"].splitlines() if "qapi GET /ready |" in line]
            for result, status, ready in [
                ({"ok": True, "worker_ok": True}, 0, True),
                ({"ok": False, "worker_ok": True, "kind": "profiles_not_ready"}, 22, False),
                ({"ok": False, "worker_ok": False, "kind": "worker_unavailable"}, 22, False),
                ({"ok": True, "worker_ok": True}, 56, False),
            ]:
                with self.subTest(language=lang, result=result, transport=status):
                    outcome = self.run_example(command, fixture, result, status)
                    self.assertEqual(outcome.returncode == 0, ready, outcome.stderr)

    def test_access_schedule_is_available_in_user_read_write_and_inline_config(self):
        schemas = self.spec["components"]["schemas"]
        for name in ("User", "UserPatch", "UserCreate", "UserEntryInput"):
            field = schemas[name]["properties"]["access_schedule"]
            self.validator(field).validate(None)
            self.validator(field).validate({
                "mode": "deny", "utc_offset_minutes": 180, "disconnect_active": True,
                "windows": [{"days": [6, 7], "start_minute": 0, "end_minute": 1440}],
            })
        validator = self.validator(schemas["AccessSchedule"])
        self.assertFalse(validator.is_valid({"mode": "allow", "windows": [], "utc_offset_minutes": 0}))
        self.assertTrue(validator.is_valid({
            "mode": "deny", "windows": [], "utc_offset_minutes": 0, "blocked_until": 1800000000
        }))
        base = {"mode": "deny", "windows": [], "utc_offset_minutes": 0}
        validator.validate({**base, "allowed_until": 1800000000})
        validator.validate({**base, "pause_from": 100, "pause_until": 200})
        self.assertFalse(validator.is_valid({**base, "pause_from": 100}))
        self.assertFalse(validator.is_valid({**base, "pause_until": 200}))
        self.assertFalse(validator.is_valid({**base, "allowed_until": None}))

    def test_user_update_documents_saved_revision_without_worker_confirmation(self):
        operation = self.methods["put", "/api/v1/users/{username}"]
        response = self.dereference(operation["responses"]["200"])
        validator = self.validator(response["content"]["application/json"]["schema"])
        pending = {"ok": False, "saved": True, "revision": REVISION, "error": "Worker unavailable"}
        validator.validate(pending)
        self.assertFalse(validator.is_valid({**pending, "saved": "true"}))
        self.assertFalse(validator.is_valid({**pending, "revision": "invalid"}))

    def test_panel_partial_lists_and_summary_have_independent_contracts(self):
        def schema(path):
            op = self.methods["get", path]
            return self.dereference(op["responses"]["200"])["content"]["application/json"]["schema"]
        row = {"username":"alice","used_bytes":12,"online":None,"online_sessions":None,"active_addresses":[]}
        partial = {"ok":True,"usage":[row],"active_accounts_available":False,"active_accounts_error":"fixture"}
        self.validator(schema("/api/usage")).validate(partial)
        self.assertFalse(self.validator(schema("/api/v1/usage")).is_valid(partial))
        outbound = {"ok":True,"profiles":[{"name":"branch","connected":True,"config_available":False}],"listing_error":"fixture"}
        self.validator(schema("/api/client/profiles")).validate(outbound)
        self.assertFalse(self.validator(schema("/api/client/profiles")).is_valid({"ok":True,"profiles":[]}))
        self.validator(schema("/api/usage/summary")).validate({"ok":True,"bytes_sent":15,"bytes_recv":0})
        self.assertFalse(self.validator(schema("/api/usage/summary")).is_valid({"ok":True,"bytes_sent":-1,"bytes_recv":0}))

    def test_kick_modes_and_legacy_default(self):
        for prefix in ("/api", "/api/v1"):
            path = prefix + "/clients/{username}/kick"
            body = self.methods["post", path]["requestBody"]["content"]["application/json"]
            schema = self.dereference(body["schema"])
            self.assertIs(schema["properties"]["reconnect_allowed"]["default"], False)
            validator = self.validator(schema)
            for value in ({}, {"profile": "main"}, {"reconnect_allowed": True}, {"reconnect_allowed": False}):
                validator.validate(value)
            for value in (None, "true", 1, [], {}):
                self.assertFalse(validator.is_valid({"reconnect_allowed": value}))
            response = self.dereference(self.methods["get", prefix + "/clients"]["responses"]["200"])
            rows = response["content"]["application/json"]["schema"]["oneOf"][0]["properties"]["clients"]
            self.assertEqual(rows["items"]["properties"]["kick_reconnect_supported"]["type"], "boolean")

    def test_bandwidth_routes_require_explicit_integer_and_document_optional_revision(self):
        for path in ("/api/clients/{username}/bandwidth", "/api/v1/clients/{username}/bandwidth"):
            operation = self.methods["post", path]
            validator = self.validator(operation["requestBody"]["content"]["application/json"]["schema"])
            validator.validate({"mbps":0})
            validator.validate({"mbps":4294967295})
            for value in ({}, {"mbps":None}, {"mbps":""}, {"mbps":-1}, {"mbps":1.5}):
                self.assertFalse(validator.is_valid(value), value)
            self.assertTrue(any(param["name"] == "X-Qeli-Revision" and not param["required"]
                                for param in operation["parameters"]))

    def test_user_delete_and_office_apply_require_a_valid_revision(self):
        delete_fixture = """
qapi() {
  if [[ $1 == GET && $2 == /users/alice ]]; then
    printf '%s\\n' "$QELI_DOC_REPLY"
    return "$QELI_DOC_HTTP_EXIT"
  fi
  if [[ $1 == DELETE && $2 == /users/alice ]]; then
    printf '%s\\n' "$3" "$4"
    return 0
  fi
  return 92
}
"""
        office_fixture = """
qapi() {
  if [[ $1 == POST && $2 == /transport/office-routes/preview && $3 == --json ]]; then
    test "$(jq -cS . <<<"$4")" = '{"gateways":["gateway-a","gateway-b"],"profile":"main"}' || return 92
    printf '%s\\n' "$QELI_DOC_REPLY"
    return "$QELI_DOC_HTTP_EXIT"
  fi
  if [[ $1 == POST && $2 == /transport/office-routes/apply ]]; then
    printf '%s\\n' "$3" "$4"
    return 0
  fi
  return 92
}
"""
        scenarios = [
            ("delete", "/api/v1/users/{username}", delete_fixture, "--header", "X-Qeli-Revision: " + REVISION),
            ("post", "/api/v1/transport/office-routes/apply", office_fixture, "--json",
             {**OFFICE_PLAN, "expected_revision": REVISION}),
            ("post", "/api/transport/office-routes/apply", office_fixture + '\nqpanel() { qapi "$@"; }\n', "--json",
             {**OFFICE_PLAN, "expected_revision": REVISION}),
        ]
        for verb, path, fixture, argument, expected in scenarios:
            examples, alias = self.operation_example(verb, path)
            for lang in ("requestEn", "requestRu"):
                command = examples[lang]
                if alias:
                    command = re.sub(r"\bqapi (?=GET|POST|PUT|DELETE)", "qpanel ", command)
                for reply, status, accepted in [
                    ({"ok": True, "revision": REVISION}, 0, True),
                    ({"ok": True, "revision": REVISION}, 56, False),
                    ({"ok": False, "revision": REVISION}, 0, False),
                    ({"ok": True, "revision": "invalid"}, 0, False),
                    ({"ok": True}, 0, False),
                ]:
                    with self.subTest(method=path, language=lang, reply=reply, transport=status):
                        result = self.run_example(command, fixture, reply, status)
                        self.assertEqual(result.returncode == 0, accepted, result.stderr)
                        if accepted:
                            option, value = result.stdout.splitlines()
                            self.assertEqual(option, argument)
                            self.assertEqual(json.loads(value) if argument == "--json" else value, expected)
                        else:
                            self.assertEqual(result.stdout, "", "The mutation was invoked after a failed read")


if __name__ == "__main__":
    unittest.main(verbosity=2)
