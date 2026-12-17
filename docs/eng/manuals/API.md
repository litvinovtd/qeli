# Qeli HTTP API

[Русский](../../ru/manuals/API.md)

The reference is built from [OpenAPI](../../api/openapi.yaml). The browser edition has method search, filters, request and response examples, authorization rules, and data models. It covers the `/api/v1` integration API and the `/api` panel routes. Server and client configuration is stored as INI.

## Integration API in 0.8.6

Use an administrator token for configuration and backups, a VPN operator token for user accounts, quotas and sessions, and a monitoring token for readiness and metrics. Existing administrator tokens keep their scope.

`GET /api/v1/ready` returns HTTP 200 when at least one profile is enabled and all enabled listeners are ready. HTTP 503 distinguishes an unavailable worker from a worker whose profiles are still starting or recovering.

`GET /api/v1/users` and `GET /api/v1/clients` accept optional `page` and `per_page` parameters. For conditional user edits, fetch `revision` with GET, send `expected_revision` with PUT or `X-Qeli-Revision` with DELETE, and handle `user_revision_conflict` by reading the current record again.

The [hosted English reference](https://litvinovtd.github.io/qeli/api/) includes request and response examples for each method.

Older token verifiers reject newly issued tokens with limited scope or
expiry. Permanent administrator tokens remain compatible. Choose the narrowest
scope that covers the methods used by the integration.

## Additional methods in 0.8.7

In the upcoming 0.8.7, an `admin` token can use these `/api/v1` methods.

| Method | Purpose |
|---|---|
| `GET /transport/tcp` | Socket diagnostics for an active TCP session. Get the `session` value from `GET /clients`. |
| `POST /transport/office-routes/preview` | Preview routes between subnets behind gateways in one profile and obtain the plan revision. |
| `POST /transport/office-routes/apply` | Apply that plan with the returned `expected_revision`. |
| `GET /logs/operations` | Up to 200 recent administrator operations. Supported mutations can include masked before and after values in `details`. |

Config saves, Quick Start, and snapshot restores report `hot_applied` and
`requires_restart`. The latter tells you whether a restart is needed. Check
`needs_full_restart` in the response or via `GET /config` to choose between
restarting Qeli and restarting the VPN worker.
| `GET /notify/deliveries` | Recent Telegram and webhook delivery outcomes. |

## Local build

From the repository root, with Python 3.11 or newer.

```bash
python -m pip install -r docs/api/requirements.txt
python -B scripts/build_api_docs.py --out .local-audit/api-docs
```

Open `.local-audit/api-docs/api/index.html` for English or `.local-audit/api-docs/api/ru/index.html` for Russian. Each edition has a downloadable localized `openapi.yaml`. The pages use local CSS and JavaScript.

## GitHub Pages

For an offline copy, download the **qeli-api-reference** artifact from the [CI run for `dev`](https://github.com/litvinovtd/qeli/actions/workflows/ci.yml?query=branch%3Adev), extract the whole archive and open its `index.html`. This does not publish to Pages.

The **API documentation** workflow becomes available for manual dispatch once its definition is on the default branch. It builds an offline artifact by default. To deploy, a repository administrator selects GitHub Actions under **Settings → Pages** and runs the workflow with `publish=true`. This replaces the existing Pages site, not just its `/api/` directory, but does not edit the `blog` branch. On the default project URL the reference will be under `/qeli/api/`, with Russian at `/qeli/api/ru/`. [Configure the publishing source](https://docs.github.com/en/pages/getting-started-with-github-pages/configuring-a-publishing-source-for-your-github-pages-site)

## Updating the reference

Edit routes, schemas, translations and examples in [openapi.yaml](../../api/openapi.yaml). The HTML build uses `x-qeli-ru` and `x-qeli-examples`. Downloadable specifications use standard OpenAPI structure. Run `python -B scripts/build_api_docs.py --check` to compare methods and paths with the Rust router.

Run `python -B scripts/test_api_docs.py` with Bash and jq in PATH. It
checks both languages, JSON schemas and example behavior with mocked responses.
CI runs these checks when building the reference.

See the [web panel guide](PANEL.md) and [INI reference](CONFIG.md) for server and panel configuration.
