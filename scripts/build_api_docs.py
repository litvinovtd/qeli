#!/usr/bin/env python3
"""Verify the documented HTTP routes and build a bilingual static API reference."""
from __future__ import annotations

import argparse
from html import escape
import json
from pathlib import Path
import re
import shutil
import tomllib

from markdown_it import MarkdownIt
import yaml

ROOT = Path(__file__).resolve().parents[1]
ASSETS = ROOT / "docs/api"
VERBS = {"get", "post", "put", "delete"}
ALIASES = "panel-aliases"
MARKDOWN = MarkdownIt("commonmark", {"html": False}).enable("table")


class ContractLoader(yaml.SafeLoader):
    def construct_mapping(self, node, deep=False):
        mapping = super().construct_mapping(node, deep=deep)
        if len(mapping) != len(node.value):
            raise ValueError(f"duplicate mapping key in OpenAPI at {node.start_mark}")
        return mapping


def operations(spec):
    return {(verb, path): entry for path, methods in spec["paths"].items()
            for verb, entry in methods.items() if verb in VERBS}


def route_methods(text, prefix):
    for declaration in re.split(r"\.route\(", text)[1:]:
        path = re.search(r'^\s*"([^"]+)"\s*,', declaration)[1]
        handlers = re.findall(r"\b(get|post|put|delete)\(([\w:]+)\)", declaration)
        if not handlers:
            raise ValueError(f"Could not read the method for {path}")
        yield from ((method, prefix + path, handler) for method, handler in handlers)


def verify_routes(spec):
    web = ROOT / "qeli/src/web"
    v1 = (web / "api/v1.rs").read_text(encoding="utf-8")
    main_routes = {(verb.lower(), "/api/v1" + path): handler for verb, path, handler in re.findall(
        r'^\s+(GET|POST|PUT|DELETE) "([^"]+)" => ([\w:]+),', v1, re.M
    )}
    panel = (web / "api/mod.rs").read_text(encoding="utf-8")
    panel = panel[panel.index("pub fn routes()"):panel.index("/// Standard API error body")]
    tokens = (web / "mod.rs").read_text(encoding="utf-8")
    tokens = tokens[tokens.index("fn token_routes("):tokens.index("fn integration_routes(")]
    panel_routes = {(method, path): handler for method, path, handler in (
        *route_methods(panel, "/api"), *route_methods(tokens, "/api")
    )}
    actual = operations(spec)
    expected = set(main_routes) | set(panel_routes)
    if not main_routes or not panel_routes or set(actual) != expected:
        raise ValueError(f"HTTP route drift. Missing: {sorted(expected - actual.keys())}. "
                         f"Extra: {sorted(actual.keys() - expected)}.")
    ids = set()
    for (verb, path), op in actual.items():
        name = f"{verb.upper()} {path}"
        if op["operationId"] in ids:
            raise ValueError(f"Duplicate operationId for {name}")
        ids.add(op["operationId"])
        if set(re.findall(r"{(\w+)}", path)) != {p["name"] for p in op.get("parameters", [])
                                                   if p["in"] == "path" and p["required"]}:
            raise ValueError(f"Missing path parameter for {name}")
        alias = op.get("x-qeli-alias-for")
        variant = op.get("x-qeli-panel-variant-of")
        canonical = path.replace("/api/", "/api/v1/", 1)
        if (verb, path) in panel_routes and (verb, canonical) in main_routes:
            # A path to the parent of web::api is absolute in the integration registry.
            panel_handler = panel_routes[verb, path]
            if panel_handler.startswith("super::"):
                panel_handler = "crate::web::" + panel_handler.removeprefix("super::")
            if main_routes[verb, canonical] == panel_handler:
                if alias != canonical or variant:
                    raise ValueError(f"Wrong panel alias for {name}")
            elif alias or variant != canonical:
                raise ValueError(f"Different panel handler requires an explicit documented variant for {name}")
        elif alias or variant:
            raise ValueError(f"Unexpected alias or panel variant for {name}")
        if not alias:
            examples = op["x-qeli-examples"]
            for field in ("requestEn", "requestRu", "response"):
                if not examples[field].strip():
                    raise ValueError(f"Missing {field} for {name}")
            if not all(op.get(key) and op["x-qeli-ru"].get(key) for key in ("summary", "description")):
                raise ValueError(f"Missing translation for {name}")
            if examples["responseLanguage"] == "json":
                json.loads(examples["response"])
        if not op["responses"]:
            raise ValueError(f"Missing response for {name}")
    validate_refs(spec, spec)
    return len(main_routes), len(panel_routes)


def validate_refs(node, spec):
    if isinstance(node, dict):
        if "$ref" in node:
            pointer = node["$ref"]
            if not pointer.startswith("#/"):
                raise ValueError(f"Use a local OpenAPI reference: {pointer}")
            value = spec
            for key in pointer[2:].split("/"):
                token = key.replace("~1", "/").replace("~0", "~")
                # JSON Pointer may address an array element, e.g. oneOf/0.
                value = value[int(token)] if isinstance(value, list) and re.fullmatch(r"0|[1-9][0-9]*", token) else value[token]
        for value in node.values():
            validate_refs(value, spec)
    elif isinstance(node, list):
        for value in node:
            validate_refs(value, spec)


def localized(obj, key, language):
    ru = obj.get("x-qeli-ru", {})
    if not isinstance(ru, dict):
        ru = {"description": ru}
    return ru.get(key, obj.get(key, "")) if language == "ru" else obj.get(key, "")


def clean_spec(node, language, labels):
    """Export a regular OpenAPI document in the selected language."""
    if isinstance(node, list):
        return [clean_spec(item, language, labels) for item in node]
    if not isinstance(node, dict):
        return node
    result = {key: clean_spec(value, language, labels) for key, value in node.items()
              if not key.startswith("x-qeli-")}
    if language == "ru":
        translation = node.get("x-qeli-ru")
        if isinstance(translation, dict):
            result.update(translation)
        elif isinstance(translation, str):
            if "description" in result:
                result["description"] = translation
            elif "name" in result and result["name"] in labels:
                result["name"] = translation
        if isinstance(node.get("tags"), list) and all(isinstance(t, str) for t in node["tags"]):
            result["tags"] = [labels.get(tag, tag) for tag in node["tags"]]
    return result


UI = {
    "en": {
        "title":"Qeli HTTP API", "skip":"Skip to content", "nav":"API sections", "search":"Search methods",
        "search_hint":"Method, path or description", "surface":"API surface", "verb":"HTTP method", "all":"All",
        "integration":"Integrations", "panel":"Panel", "aliases":"Compatible panel routes", "guide":"Authorization and examples",
        "models":"Data models and webhooks", "formats":"OpenAPI YAML", "empty":"No methods match these filters.",
        "copy":"Copy", "copied":"Copied", "copy_failed":"Select and copy the text.", "request":"Request",
        "response":"Example response", "alternative":"Alternative response", "params":"Parameters",
        "required":"required", "optional":"optional", "body":"Request body", "statuses":"Response formats",
        "alias":"Panel address", "canonical":"Integration method", "authorization":"Authorization",
        "bearerAuth":"Bearer token", "panelSession":"Admin session cookie", "panelBasic":"HTTP Basic", "anonymous":"Sign in",
        "response_notes":"HTTP status and application result",
    },
    "ru": {
        "title":"HTTP API Qeli", "skip":"К содержанию", "nav":"Разделы API", "search":"Поиск методов",
        "search_hint":"Метод, адрес или описание", "surface":"Контур API", "verb":"HTTP-метод", "all":"Все",
        "integration":"Интеграции", "panel":"Панель", "aliases":"Совместимые маршруты панели",
        "guide":"Авторизация и запуск примеров", "models":"Модели данных и вебхуки", "formats":"OpenAPI YAML",
        "empty":"По заданным фильтрам ничего не найдено.", "copy":"Копировать", "copied":"Скопировано",
        "copy_failed":"Выделите и скопируйте текст.", "request":"Запрос", "response":"Пример ответа",
        "alternative":"Другой вариант ответа", "params":"Параметры", "required":"обязательно", "optional":"необязательно",
        "body":"Тело запроса", "statuses":"Форматы ответов", "alias":"Маршрут панели", "canonical":"Метод интеграции",
        "authorization":"Авторизация", "bearerAuth":"Bearer-токен", "panelSession":"Сессия администратора",
        "panelBasic":"HTTP Basic", "anonymous":"Вход", "response_notes":"HTTP-статус и результат операции",
    },
}


def code_block(title, code, ui):
    return (f'<section class="example"><div class="example-title"><h4>{escape(title)}</h4>'
            f'<button type="button" class="copy" hidden>{ui["copy"]}</button></div>'
            f'<pre><code>{escape(code)}</code></pre></section>')


def ref_name(schema):
    return schema.get("$ref", "").rsplit("/", 1)[-1]


def resolve(spec, node, section):
    return spec["components"][section][ref_name(node)] if "$ref" in node else node


def type_label(schema):
    if "enum" in schema:
        return " | ".join(str(value) for value in schema["enum"])
    if "$ref" in schema:
        return ref_name(schema)
    if "anyOf" in schema or "oneOf" in schema:
        return " | ".join(type_label(item) for item in schema.get("anyOf", schema.get("oneOf")))
    kind = schema.get("type", "JSON")
    return " | ".join(kind) if isinstance(kind, list) else kind


def request_details(spec, op, ui, language):
    parts = []
    params = op.get("parameters", [])
    if params:
        parts.append(f'<h4>{ui["params"]}</h4><dl class="fields">')
        for param in params:
            required = ui["required"] if param.get("required", False) else ui["optional"]
            schema = escape(type_label(param["schema"]))
            description = escape(localized(param, "description", language))
            parts.append(f'<div><dt><code>{escape(param["name"])}</code> <span>{param["in"]}</span></dt>'
                         f'<dd>{description} <code>{schema}</code> · {required}</dd></div>')
        parts.append("</dl>")
    body = op.get("requestBody")
    if body:
        parts.append(f'<h4>{ui["body"]}</h4>')
        for mime, data in body["content"].items():
            schema = data["schema"]
            resolved = resolve(spec, schema, "schemas")
            required = set(resolved.get("required", []))
            parts.append(f'<p><code>{escape(mime)}</code>'
                         f'{f" · <code>{escape(ref_name(schema))}</code>" if ref_name(schema) else ""} '
                         f'· {ui["required"]}</p>')
            if resolved.get("properties"):
                parts.append('<dl class="fields">')
                for key, field in resolved["properties"].items():
                    status = ui["required"] if key in required else ui["optional"]
                    parts.append(f'<div><dt><code>{escape(key)}</code></dt>'
                                 f'<dd><code>{escape(type_label(field))}</code> · {status}</dd></div>')
                parts.append("</dl>")
    return "".join(parts)


def render_operation(spec, entries, verb, path, op, ui, language):
    alias = op.get("x-qeli-alias-for")
    source = entries[verb, alias] if alias else op
    samples = source["x-qeli-examples"]
    request = samples["requestRu" if language == "ru" else "requestEn"]
    if alias:
        request = re.sub(r"\bqapi (?=GET|POST|PUT|DELETE)", "qpanel ", request)
    description = localized(source, "description", language)
    if alias:
        details = f'<p>{ui["canonical"]} <a href="#{escape(source["operationId"])}"><code>{escape(alias)}</code></a></p>'
        description = localized(op, "description", language)
    else:
        counterpart = path.replace("/api/v1/", "/api/", 1)
        panel_op = entries.get((verb, counterpart))
        details = (f'<p>{ui["alias"]} <a href="#{escape(panel_op["operationId"])}"><code>{escape(counterpart)}</code></a></p>'
                   if panel_op and panel_op.get("x-qeli-alias-for") else "")
    auth = op.get("security", spec["security"])
    auth_label = " / ".join(ui[k] for scheme in auth for k in scheme) if auth else ui["anonymous"]
    statuses = []
    for status, response in op["responses"].items():
        response = resolve(spec, response, "responses")
        media = ", ".join(response.get("content", {}))
        statuses.append(f'<li><code>{escape(status)}</code> {escape(localized(response,"description",language))}'
                        f'{f" <code>{escape(media)}</code>" if media else ""}</li>')
    examples = code_block(ui["request"], request, ui) + code_block(ui["response"], samples["response"], ui)
    examples += "".join(code_block(ui["alternative"], alt["value"], ui) for alt in samples.get("additionalResponses", []))
    surface = "integration" if path.startswith("/api/v1/") else "panel"
    return f'''<details class="operation" id="{escape(op["operationId"])}" data-verb="{verb}" data-surface="{surface}">
<summary><span class="verb {verb}">{verb.upper()}</span><code>{escape(path)}</code>
<span class="summary-label">{escape(localized(op,"summary",language))}</span></summary>
<div class="operation-content">
<p class="auth">{ui["authorization"]} · {escape(auth_label)}</p>
<div class="description">{MARKDOWN.render(description)}</div>{details}
{request_details(spec,op,ui,language)}
<div class="examples">{examples}</div>
<details class="status-list"><summary>{ui["statuses"]}</summary><ul>{"".join(statuses)}</ul></details>
</div></details>'''


def render_page(spec, language, version):
    ui = UI[language]
    entries = operations(spec)
    grouped = {tag["name"]: [] for tag in spec["tags"]}
    grouped[ALIASES] = []
    labels = {tag["name"]: tag.get("x-qeli-ru", tag["name"]) if language == "ru" else tag["name"] for tag in spec["tags"]}
    labels[ALIASES] = ui["aliases"]
    for (verb, path), entry in entries.items():
        group = ALIASES if entry.get("x-qeli-alias-for") else entry["tags"][0]
        grouped[group].append(render_operation(spec,entries,verb,path,entry,ui,language))
    navigation, sections = [], []
    for i, (group, methods) in enumerate(grouped.items()):
        group_id = f"group-{i+1}"
        label = escape(labels[group])
        navigation.append(f'<li><a href="#{group_id}">{label}</a></li>')
        sections.append(f'<section class="group" id="{group_id}"><h2>{label}</h2>{"".join(methods)}</section>')
    lang_link = "../index.html" if language == "ru" else "ru/index.html"
    other_language = "English" if language == "ru" else "Русский"
    other_code = "en" if language == "ru" else "ru"
    assets = "../assets" if language == "ru" else "assets"
    guide = spec["x-qeli-guide"][language]
    return f'''<!doctype html>
<html lang="{language}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{ui["title"]}</title>
<link rel="stylesheet" href="{assets}/reference.css">
<script src="{assets}/reference.js" defer></script>
</head>
<body data-copy="{ui["copy"]}" data-copied="{ui["copied"]}" data-copy-failed="{ui["copy_failed"]}">
<a class="skip" href="#content">{ui["skip"]}</a>
<header class="topbar"><a class="brand" href="#content">Qeli <span>API</span></a>
<span class="version">Qeli {escape(version)} · API v{escape(spec["info"]["version"])}</span>
<div class="topbar-actions"><a id="language-link" href="{lang_link}" hreflang="{other_code}" lang="{other_code}">{other_language}</a>
<a href="openapi.yaml" download>{ui["formats"]}</a></div></header>
<div class="layout"><aside class="sidebar">
<nav aria-label="{ui["nav"]}"><ul>{"".join(navigation)}</ul></nav>
</aside><main id="content">
<h1>{ui["title"]}</h1>
<p class="intro">{escape(localized(spec["info"],"description",language))}</p>
<details class="guide"><summary>{ui["guide"]}</summary><div class="prose">{MARKDOWN.render(guide["usage"])}</div></details>
<details class="guide"><summary>{ui["models"]}</summary><div class="prose">{MARKDOWN.render(guide["models"])}</div></details>
<div class="filters" hidden>
<label>{ui["search"]}<input type="search" id="search" placeholder="{ui["search_hint"]}" autocomplete="off"></label>
<label>{ui["surface"]}<select id="surface"><option value="">{ui["all"]}</option><option value="integration">{ui["integration"]}</option><option value="panel">{ui["panel"]}</option></select></label>
<label>{ui["verb"]}<select id="verb"><option value="">{ui["all"]}</option>
<option>GET</option><option>POST</option><option>PUT</option><option>DELETE</option></select></label>
</div>
<p id="no-results" role="status" hidden>{ui["empty"]}</p>
<div id="methods">{"".join(sections)}</div>
</main></div>
</body></html>
'''


def build(spec, output):
    version = tomllib.loads((ROOT / "qeli/Cargo.toml").read_text(encoding="utf-8"))["package"]["version"]
    base = output / "api"
    labels = {tag["name"]:tag["x-qeli-ru"] for tag in spec["tags"]}
    for language, target in (("en", base), ("ru", base / "ru")):
        target.mkdir(parents=True, exist_ok=True)
        (target / "index.html").write_text(render_page(spec,language,version),encoding="utf-8",newline="\n")
        export = clean_spec(spec,language,labels)
        (target / "openapi.yaml").write_text(yaml.safe_dump(export, allow_unicode=True, sort_keys=False),
                                             encoding="utf-8",newline="\n")
    (base / "assets").mkdir(exist_ok=True)
    for file in ("reference.css", "reference.js"):
        shutil.copyfile(ASSETS / file, base / "assets" / file)
    (output / "index.html").write_text(
        '<!doctype html><html lang="en"><meta charset="utf-8"><title>Qeli HTTP API</title>'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        '<main><h1>Qeli HTTP API</h1><p><a href="api/index.html">English</a> · '
        '<a href="api/ru/index.html" hreflang="ru" lang="ru">Русский</a></p></main></html>\n',
        encoding="utf-8", newline="\n",
    )
    print(f"Built {base / 'index.html'} and {base / 'ru/index.html'}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="Validate the contract against the Rust router")
    parser.add_argument("--out", type=Path, help="Directory for the generated site (api/ is created inside it)")
    args = parser.parse_args()
    if args.check == (args.out is not None):
        parser.error("choose either --check or --out")
    spec = yaml.load((ASSETS / "openapi.yaml").read_text(encoding="utf-8"), Loader=ContractLoader)
    integration, panel = verify_routes(spec)
    print(f"API contract matches the router: {integration} integration and {panel} panel operations")
    if args.out:
        build(spec,args.out)


if __name__ == "__main__":
    main()
