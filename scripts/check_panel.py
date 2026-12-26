#!/usr/bin/env python3
"""Static quality gate for the embedded web panel.

Run from the repository root::

    python3 scripts/check_panel.py

The panel has no bundler/runtime test harness, so regressions previously entered as plain HTML:
unstyled native selects, keyboard-inaccessible clickable divs, duplicate dictionary entries and
new JS-bound strings that never reached the DOM translator. This check deliberately uses only the
standard library so it runs in every release/CI environment.
"""

from __future__ import annotations

import ast
import re
import sys
from collections import Counter
from html.parser import HTMLParser
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TEMPLATES = ROOT / "qeli" / "src" / "web" / "templates"
I18N = ROOT / "qeli" / "src" / "web" / "assets" / "i18n.js"
SELECT_CSS = ROOT / "qeli" / "web-assets" / "input.css"

failures: list[str] = []


def fail(path: Path, line: int, message: str) -> None:
    failures.append(f"{path.relative_to(ROOT)}:{line}: {message}")


STRING_KEY = re.compile(r"^\s*(['\"])((?:\\.|.)*?)\1\s*:", re.MULTILINE)
TRANSLATE_CALL = re.compile(r"\bqeliT(?:f)?\(\s*(['\"])((?:\\.|.)*?)\1", re.DOTALL)


def decode_js_string(quote: str, body: str) -> str:
    try:
        return ast.literal_eval(f"{quote}{body}{quote}")
    except (SyntaxError, ValueError):
        return body.replace(r"\n", "\n").replace(r"\'", "'").replace(r'\"', '"')


# Account for classes installed by the shared page-size component, not
# arbitrary selects. The browser suite also verifies the mounted options.
page_size_mount = re.search(
    r"querySelectorAll\('select\.qeli-page-size:empty'\)\)\s*\{\s*"
    r"select\.classList\.add\(([^)]+)\);[^}]*select\.append\(fragment\('qeli-page-options'\)\)",
    (TEMPLATES / "layout.html").read_text(encoding="utf-8"),
)
page_size_classes = set(re.findall(r"'([\w-]+)'", page_size_mount[1])) if page_size_mount else set()

i18n_text = I18N.read_text(encoding="utf-8")
dictionary_entries = [decode_js_string(match.group(1), match.group(2)) for match in STRING_KEY.finditer(i18n_text)]
dictionary = set(dictionary_entries)

for key, count in Counter(dictionary_entries).items():
    if count > 1:
        fail(I18N, 1, f"duplicate RU dictionary key ({count} copies): {key!r}")


def line_at(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def technical_label(value: str) -> bool:
    stripped = value.strip()
    if not stripped:
        return True
    # Symbols and protocol/config values are intentionally language-neutral.
    if not any(character.isalpha() for character in stripped):
        return True
    if "{{" in stripped or "{%" in stripped:
        return True
    if stripped == "qeli show-identity" or re.fullmatch(r"jc\s+\([^)]*\)", stripped):
        return True
    return bool(re.fullmatch(r"[A-Za-z0-9_.:/+×-]+", stripped))


def technical_placeholder(value: str) -> bool:
    # Single tokens and examples containing config/network punctuation should not be translated.
    # Human instructions such as "Search profiles" or "auto from the link" must be.
    return " " not in value or bool(re.search(r"[/:=\[\]{}<>$0-9]", value))
VOID_TAGS = {
    "area", "base", "br", "col", "embed", "hr", "img", "input",
    "link", "meta", "param", "source", "track", "wbr",
}
NON_VISIBLE_TAGS = {"script", "style", "textarea"}



class TemplateAudit(HTMLParser):
    def __init__(self, path: Path, source: str) -> None:
        super().__init__(convert_charrefs=True)
        self.path = path
        self.source = source
        self.element_stack: list[tuple[str, dict[str, str | None], int]] = []
        self.control_fields: list[tuple[int, dict[str, str | None], bool]] = []
        self.label_targets: set[str] = set()
        self.static_ids: set[str] = set()
        self.label_names = ("aria-label", "aria-labelledby", ":aria-label", ":aria-labelledby")

    @property
    def line(self) -> int:
        return self.getpos()[0]

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        data = dict(attrs)
        if tag not in VOID_TAGS:
            self.element_stack.append((tag, data, self.line))
        classes = set((data.get("class") or "").split())
        if tag == "select" and "qeli-page-size" in classes:
            classes.update(page_size_classes)
        input_type = (data.get("type") or "text").lower()

        for name, value in attrs:
            if not value:
                continue
            if name.startswith(("@", "x-on:")):
                expression = value.strip()
                if ";" in expression.rstrip(";"):
                    fail(self.path, self.line, "CSP Alpine event handlers must contain one expression")
            forbidden_csp_syntax = ("Object.entries(", "parseInt(", "randHex(", ".replace(/", "?.", "??", "=>")
            if name.startswith(("@", ":", "x-")) and any(
                token in value for token in forbidden_csp_syntax
            ):
                fail(self.path, self.line, "Alpine expression uses syntax/global unavailable in the CSP build")

        # Component coverage includes the standalone login page and every modal/template.
        expected = None
        if tag == "select": expected = "dui-select"
        elif tag == "textarea": expected = "dui-textarea"
        elif tag == "input" and input_type != "hidden":
            expected = {"checkbox":"dui-checkbox", "radio":"dui-radio", "file":"dui-file-input", "range":"dui-range"}.get(input_type, "dui-input")
            if input_type == "checkbox" and "dui-toggle" in classes: expected = "dui-toggle"
        elif tag == "table": expected = "dui-table"
        elif "btn" in classes: expected = "dui-btn"
        elif "card" in classes or "modal" in classes or tag == "dialog": expected = "dui-card"
        if expected and expected not in classes:
            fail(self.path, self.line, f"shared daisyUI component missing: {expected}")
        if tag == "table" and "qeli-table" not in classes:
            fail(self.path, self.line, "table must use the shared panel typography and spacing")
        if tag == "dialog":
            if "qeli-dialog" not in classes or not data.get("aria-labelledby") or not data.get("@cancel.prevent"):
                fail(self.path, self.line, "native dialog must use shared styles, a title and an explicit cancel handler")
        if {"modal-bg", "transport-kind", "users-pagination", "notify-switch"} & classes:
            fail(self.path, self.line, "obsolete panel presentation class")
        if "qeli-icon" in classes and data.get("aria-hidden") != "true":
            fail(self.path, self.line, "decorative shared icon must be hidden from assistive technology")

        # Login keeps its standalone layout and the same shared component controls.
        bespoke_login = self.path.name == "login.html"
        if tag == "select":
            inline_style = data.get("style") or ""
            if re.search(r"(?:^|;)\s*(?:inline-size|width)\s*:", inline_style, re.IGNORECASE):
                fail(
                    self.path,
                    self.line,
                    "select width must be content-fitted or inherited, never fixed inline",
                )
            fixed_width_classes = sorted(
                item for item in classes
                if item.startswith("w-") and item not in {"w-auto", "w-full"}
            )
            if fixed_width_classes:
                fail(self.path, self.line, f"select uses fixed width classes: {fixed_width_classes}")
        if not bespoke_login:
            if tag == "select" and "inp" not in classes:
                fail(self.path, self.line, "select must use the shared .inp control")
            if tag == "input" and input_type in {"text", "password", "search", "number", "email", "url", "tel"} and "inp" not in classes:
                fail(self.path, self.line, f"{input_type} input must use the shared .inp control")
            if tag == "textarea" and not ({"inp", "code-editor"} & classes):
                fail(self.path, self.line, "textarea must use .inp or .code-editor")

        if self.path.name == "config.html":
            if identifier := data.get("id"):
                if identifier in self.static_ids:
                    fail(self.path, self.line, f"duplicate configuration id: {identifier!r}")
                self.static_ids.add(identifier)
            if tag == "label" and (target := data.get("for")):
                self.label_targets.add(target)
            native_control = tag in {"input", "select", "textarea"} and input_type != "hidden"
            if native_control or "toggle-wrap" in classes:
                wrapped = any(element == "label" for element, _, _ in self.element_stack)
                self.control_fields.append((self.line, data, wrapped))

        for attr in ("title", "aria-label", "data-label", "alt"):
            value = data.get(attr)
            if value and not attr.startswith(":") and not value.startswith(("qeliT(", "ev.")):
                if value not in dictionary and not technical_label(value):
                    fail(self.path, self.line, f"{attr} has no RU translation: {value!r}")
        placeholder = data.get("placeholder")
        if placeholder and not technical_placeholder(placeholder) and placeholder not in dictionary:
            fail(self.path, self.line, f"placeholder has no RU translation: {placeholder!r}")

        click = data.get("@click") or data.get("x-on:click")
        if tag == "div" and click:
            allowed = bool(
                {"toggle-wrap", "modal", "modal-bg"} & classes
                or data.get("role") in {"button", "switch", "dialog"}
                or data.get("@click.self")
                or (data.get("x-show") == "sidebarOpen" and click == "closeSidebar()")
            )
            if not allowed:
                fail(self.path, self.line, "clickable div must be a shared toggle, modal, or keyboard-operable role")

    def handle_data(self, data: str) -> None:
        if not self.element_stack:
            return
        if any(tag in NON_VISIBLE_TAGS for tag, _, _ in self.element_stack):
            return
        if any(
            attrs.get("data-i18n-skip") is not None or attrs.get("x-text") is not None
            for _, attrs, _ in self.element_stack
        ):
            return
        tag, attrs, start_line = self.element_stack[-1]
        text = " ".join(data.split())
        if not text:
            return
        # An option without value submits its visible text as the configuration value. The
        # runtime translator intentionally leaves those protocol enum tokens untouched.
        if tag == "option" and "value" not in attrs:
            return
        if text not in dictionary and not technical_label(text):
            fail(self.path, start_line, f"visible text has no RU translation: {text!r}")

    def verify_labels(self) -> None:
        for target in self.label_targets - self.static_ids:
            fail(self.path, 1, f"configuration label points to a missing id: {target!r}")
        for line, attrs, wrapped in self.control_fields:
            if not (wrapped or attrs.get("id") in self.label_targets
                    or any(attrs.get(name) for name in self.label_names)):
                fail(self.path, line, "configuration control needs a label")
            for name in (attrs.get("aria-labelledby") or "").split():
                if name not in self.static_ids:
                    fail(self.path, line, f"configuration control points to a missing label: {name!r}")

    def handle_endtag(self, tag: str) -> None:
        for index in range(len(self.element_stack) - 1, -1, -1):
            if self.element_stack[index][0] == tag:
                del self.element_stack[index:]
                return


template_paths = sorted(TEMPLATES.glob("*.html"))
if not template_paths:
    raise SystemExit("panel templates not found; refusing to pass an unchecked tree")

for path in template_paths:
    source = path.read_text(encoding="utf-8")
    for match in TRANSLATE_CALL.finditer(source):
        key = decode_js_string(match.group(1), match.group(2))
        if key not in dictionary:
            fail(path, line_at(source, match.start()), f"qeliT/qeliTf literal has no RU translation: {key!r}")
    parser = TemplateAudit(path, source)
    try:
        parser.feed(source)
        parser.verify_labels()
    except Exception as error:  # fail closed on malformed input/parser surprises
        fail(path, parser.line, f"HTML audit failed: {error}")

# Selects must remain locale-independent: the shared CSS keeps native values left-aligned,
# reserves space for the custom arrow, and JavaScript fits compact controls to the longest
# translated/dynamic option.
select_css = SELECT_CSS.read_text(encoding="utf-8")
select_block_match = re.search(r"select\.inp\s*\{(?P<body>[^}]*)\}", select_css, re.DOTALL)
if not select_block_match:
    fail(SELECT_CSS, 1, "shared select.inp styling block is missing")
    select_block = ""
else:
    select_block = select_block_match.group("body")
for marker in (
    "text-align:left",
    "text-align-last:left",
):
    if marker not in select_block:
        fail(SELECT_CSS, 1, f"shared select.inp styling is missing {marker!r}")
component_css = (SELECT_CSS.parent / "components.css").read_text(encoding="utf-8")
if not re.search(r":root\s+select\.dui-select\s*\{[^}]*padding-inline:\s*\.65rem\s+1\.8rem", component_css):
    fail(SELECT_CSS.parent / "components.css", 1, "shared select control does not reserve the dropdown arrow space")
for marker in ("text-align:center", "text-align-last:center"):
    if marker in select_block:
        fail(SELECT_CSS, 1, f"shared select.inp styling must not contain {marker!r}")
for marker in ("select.inp.inp-fit", "--qeli-select-fit-width"):
    if marker not in select_css:
        fail(SELECT_CSS, 1, f"localized select auto-fitting is missing {marker!r}")
for marker in ("select.inp-fit, select[data-select-fit]", "--qeli-select-fit-width"):
    if marker not in i18n_text:
        fail(I18N, 1, f"localized select auto-fitting is missing {marker!r}")

# Placeholders are examples, not saved values. Keep a dedicated token for both themes and
# apply it to every input/textarea; a class-only rule previously left some fields too dark.
placeholder_block = re.search(
    r"input::placeholder\s*,\s*textarea::placeholder\s*\{(?P<body>[^}]*)\}",
    select_css,
)
if not placeholder_block or "color:var(--txt-placeholder)" not in placeholder_block.group("body"):
    fail(SELECT_CSS, 1, "global input/textarea placeholder colour token is missing")
if not placeholder_block or "opacity:1" not in placeholder_block.group("body"):
    fail(SELECT_CSS, 1, "placeholder opacity must be normalized across browsers")
if select_css.count("--txt-placeholder:") < 2:
    fail(SELECT_CSS, 1, "placeholder token must be defined for dark and light themes")

# Alpine evaluates x-text/x-title expressions as soon as its deferred script runs. qeliT must
# already exist at that point or dynamic labels render empty until an unrelated state change.
layout_path = TEMPLATES / "layout.html"
layout_source = layout_path.read_text(encoding="utf-8")
i18n_pos = layout_source.find('src="assets/i18n.js')
alpine_pos = layout_source.find('src="assets/alpine.js')
if i18n_pos < 0 or alpine_pos < 0 or i18n_pos > alpine_pos:
    fail(layout_path, 1, "i18n.js must load before Alpine initializes translated expressions")

# The CSP Alpine evaluator does not resolve arbitrary window globals from x-text. Dashboard
# uptime used to call the shared global dur() directly, which left every cell empty after the
# switch to @alpinejs/csp. Keep the expression backed by a component method.
dashboard_path = TEMPLATES / "dashboard.html"
dashboard_source = dashboard_path.read_text(encoding="utf-8")
if 'x-text="dur(c.connected_secs)"' not in dashboard_source:
    fail(dashboard_path, 1, "dashboard must render the server-provided connected_secs value")
if not re.search(r"\bdur\(value\)\s*\{[^}]*window\.dur", dashboard_source):
    fail(dashboard_path, 1, "dashboard duration formatter must be exposed through Alpine component data")

# A native modal keeps profile details out of the list and owns keyboard focus.
transport_path = TEMPLATES / "transport.html"
transport_source = transport_path.read_text(encoding="utf-8")
if (not re.search(r'<dialog\b[^>]*class="[^"]*\btransport-details-dialog\b[^"]*"', transport_source)
        or "@cancel.prevent" not in transport_source
        or ".showModal()" not in transport_source):
    fail(transport_path, 1, "transport profile diagnostics must open in the native modal")
if ('x-show="expanded===profile.name"' in transport_source
        or "Show details" in transport_source):
    fail(transport_path, 1, "open transport diagnostics from the profile name")

# The global counter is the number of live inbound sessions returned by /api/status, not the
# number of configured users or outbound profiles. Keep the label and Alpine field honest.
if "Inbound sessions:" not in layout_source or "activeInboundSessions" not in layout_source:
    fail(layout_path, 1, "global status counter must be labelled as inbound sessions")
if "Total clients:" in layout_source:
    fail(layout_path, line_at(layout_source, layout_source.index("Total clients:")),
         "ambiguous total-client label must not return")

# A running client's multiline log belongs in structured diagnostics. The table may retain a
# one-line error summary for an old process without a status sidecar, but must never expand an
# otherwise healthy row with the raw tail.
client_path = TEMPLATES / "client.html"
client_source = client_path.read_text(encoding="utf-8")
if 'p.connected && p.log_tail' in client_source or 'x-text="p.log_tail"' in client_source:
    fail(client_path, 1, "outbound profile rows must not render the raw multiline log tail")
if "profileIssue(p)" not in client_source or "lastLine(profile.log_tail)" not in client_source:
    fail(client_path, 1, "legacy client errors need a bounded one-line log fallback")

# IPv6 route policy is common enough to be first-class in the outbound profile form. Keep the
# Field editor, its lossless parser and the Rust serializer in sync; otherwise a newly-created
# profile can use these keys only through Raw INI, or a later Field save can drop them.
client_api_path = ROOT / "qeli" / "src" / "web" / "api" / "client.rs"
client_api_source = client_api_path.read_text(encoding="utf-8")
for key in ("include", "exclude", "lan_subnet_ipv6"):
    if f'x-model="form.{key}"' not in client_source:
        fail(client_path, 1, f"outbound profile form must expose {key}")
    if f"{key}:'{key}'" not in client_source:
        fail(client_path, 1, f"Field/Raw parser must round-trip {key}")
    if f'"{key}"' not in client_api_source:
        fail(client_api_path, 1, f"profile API must serialize {key}")

# The Users table merges active dual-stack addresses from the per-account summary
# with the static addresses. The usage API translates legacy worker replies.
users_path = TEMPLATES / "users.html"
users_source = users_path.read_text(encoding="utf-8")
if ("apiFetch('api/usage')" not in users_source or "row.active_addresses" not in users_source
        or "addressRows(u)" not in users_source):
    fail(users_path, 1, "users table must merge active and fixed tunnel addresses")
if "apiFetch('api/clients')" in users_source:
    fail(users_path, 1, "users table must use the per-account summary for live session data")

control_path = ROOT / "qeli" / "src" / "server" / "control.rs"
control_source = control_path.read_text(encoding="utf-8")
if "pub addresses: Vec<String>" not in control_source or ".assigned_addresses()" not in control_source:
    fail(
        control_path, 1,
        "list-clients must expose every assigned dual-stack address alongside the legacy primary IP",
    )

if failures:
    print("panel checks FAILED:")
    for item in failures:
        print(f"  - {item}")
    raise SystemExit(1)

print(f"panel checks OK: {len(template_paths)} templates, {len(dictionary)} RU strings")
