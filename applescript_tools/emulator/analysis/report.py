"""The emulation report: trace, IOCs, dropped files and unanswered questions,
as JSON-ready data and as a terminal summary."""

from __future__ import annotations

import hashlib
import ipaddress
import posixpath
import re
from urllib.parse import urlparse

from applescript_tools.emulator.core import values as V
from applescript_tools.emulator.core.render import to_json

_URL = re.compile(r"(?i)\b(?:https?|ftp)://[^\s'\"<>`|;)\\]+")
_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_DOMAIN = re.compile(
    r"(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"(?:com|net|org|io|ru|cn|xyz|top|info|biz|co|me|site|online|club|cc|tk|pw|su|ws|"
    r"us|uk|de|fr|jp|kr|br|nl|ch|se|link|click|shop|store|icu|vip|invalid|example)\b(?![.\w-])"
    # (not followed by another label: `group.com.apple.notes` is not `group.com`)
    # (not .app, .zip, .dev, .live, .in: bundle and file names. Hosts in URLs count whatever their TLD.)
)

# trace event fields that hold text worth scanning for IOCs
_SCAN_FIELDS = ("command", "message", "text", "stdout", "preview", "urls", "decompiled", "value", "specifier",
                "expanded", "decoded", "headers", "data", "form")


def build_report(emu) -> dict:
    events = emu.trace
    dropped = []
    listed = {}  # (path, content) -> its entry: a file written and deleted in a loop is listed once
    vfs = emu.mac.vfs
    # the files on the disk at the end, then the ones the script deleted (a stage it ran and cleaned up)
    for path, f, deleted in ([(p, f, False) for p, f in vfs.files.items() if f.written]
                             + [(p, f, True) for p, f in vfs.removed]):
        key = (path, f.data.render() if isinstance(f.data, V.Unknown) else f.data)
        if key in listed:
            listed[key]["events"] += [seq for seq in f.events if seq not in listed[key]["events"]]
            continue
        entry = listed[key] = {"path": path, "events": list(f.events)}
        if deleted:
            entry["deleted"] = True
        if isinstance(f.data, V.Unknown):
            entry["content"] = {"unknown": f.data.render()}
        else:
            entry["size"] = len(f.data)
            entry["sha256"] = hashlib.sha256(f.data).hexdigest()
            entry["type"] = file_type(f.data)
            entry["data"] = f.data
        dropped.append(entry)
    dropped.sort(key=lambda d: (d["path"], not d.get("deleted")))  # what a path held last comes last

    root = getattr(emu, "root_script", None)
    variables = {}
    if emu.run_frame is not None:
        variables["run"] = {k: to_json(v) for k, v in emu.run_frame.locals.items()}
    if root is not None:
        variables["globals"] = {k: to_json(v) for k, v in root.globals.items()}
        variables["properties"] = {
            k: to_json(v) for k, v in root.properties.items() if not isinstance(v, V.ScriptObject)
        }
    report_iocs = extract_iocs(emu)
    provenance = ioc_provenance(emu, report_iocs)
    report_iocs["dropped_sha256"] = [{"path": d["path"], "sha256": d["sha256"], "type": d["type"]}
                                     for d in dropped if "sha256" in d and d["size"]]
    return {
        "status": getattr(emu, "status", None),
        "home": emu.mac.home,
        "result": to_json(getattr(emu, "result", None)),
        "steps": emu.steps,
        "events": events,
        "iocs": report_iocs,
        "ioc_provenance": provenance,
        "dropped_files": dropped,
        "decoded_strings": _maximal(emu.decoded_strings),
        "nested_scripts": emu.nested_scripts,
        "apps": emu.apps_seen,
        "unanswered": emu.answers.unanswered,
        "answered_interactively": emu.answers.typed,
        "variables": variables,
    }


_MAGIC = [
    (b"\xca\xfe\xba\xbe", "Mach-O universal binary"), (b"\xcf\xfa\xed\xfe", "Mach-O 64-bit"),
    (b"\xce\xfa\xed\xfe", "Mach-O 32-bit"), (b"\xfe\xed\xfa\xcf", "Mach-O 64-bit (big-endian)"),
    (b"Fasd", "compiled AppleScript"), (b"PK\x03\x04", "zip"), (b"\x1f\x8b", "gzip"),
    (b"bplist", "binary plist"), (b"<?xml", "XML"), (b"%PDF", "PDF"), (b"\x7fELF", "ELF"), (b"#!", "script"),
    (b"MZ", "Windows executable"), (b"x\x01", "zlib"), (b"x\x9c", "zlib"), (b"\xfd7zXZ", "xz"),
]


def file_type(data: bytes) -> str:
    """A rough file type from the first bytes."""
    for magic, name in _MAGIC:
        if data.startswith(magic):
            return name
    head = data[:512]
    try:
        text = head.decode("utf-8")
    except UnicodeDecodeError:
        return "data"
    if "<html" in text.lower() or "<meta" in text.lower():
        return "HTML"
    return "text" if text.isprintable() or "\n" in text else "data"


def _maximal(strings):
    """Drop strings that are a prefix of a later one: the steps of a string
    built up in a loop, keeping only the finished value."""
    out = []
    for i, s in enumerate(strings):
        if not any(t != s and t.startswith(s) for t in strings[i + 1:]):
            out.append(s)
    return out


# ---- provenance -----------------------------------------------------------------

PROVENANCE_KEYS = ("urls", "domains", "ips", "files_written", "files_read", "files_executed", "paths_probed")

# profile fields that can end up inside an IOC (a URL parameter, a path)
_PROFILE_FIELDS = ("user", "long_user", "computer_name", "hostname", "public_ip", "ip", "mac", "serial",
                   "hardware_uuid", "hw_model", "model_name", "chip", "os_version", "build_version")


def _injected(emu):
    """[(tag, value)]: values the emulator or the analyst supplied, as
    opposed to values the script computed."""
    out = []
    p = emu.answers.profile
    for field in _PROFILE_FIELDS:
        v = p.get(field)
        if isinstance(v, (str, int)) and len(str(v)) >= 3:
            out.append((f"profile: {field}", str(v)))
    if isinstance(p.get("dialog_text"), str) and len(p["dialog_text"]) >= 3:
        out.append(("profile: dialog_text", p["dialog_text"]))

    def replies(spec, *keys):
        for k in keys:
            v = spec.get(k)
            for x in (v if isinstance(v, list) else [v]):
                if isinstance(x, (str, int)) and len(str(x).strip()) >= 3:
                    yield str(x).strip()

    a = emu.answers
    typed = {(t["kind"], t["key"]) for t in a.typed}
    for rules, keys in ((a.shell_rules, ("stdout",)), (a.dialog_rules, ("answers", "answer")),
                        (a.url_rules, ("body",))):
        for rule in rules:
            tag = "interactive" if rule.spec.get("exact") and any(rule.pattern == k for _, k in typed) else "answers"
            out += [(tag, v) for v in replies(rule.spec, *keys)]
    for table in a.apps.values():
        for v in table.values():
            out += [("answers", str(x)) for x in (v if isinstance(v, list) else [v]) if isinstance(x, (str, int))
                    and len(str(x)) >= 3]
    for t in a.typed:
        if isinstance(t.get("value"), str) and len(t["value"].strip()) >= 3:
            out.append(("interactive", t["value"].strip()))
    # values the emulator made up: random numbers, UUIDs
    out += [(f"emulator: {kind}", v) for kind, v in getattr(emu, "generated", []) if len(v) >= 4]
    return out


def _assumed_entries(emu):
    """Placeholder entries --assume-files put in folder listings: {(folder, entry)}."""
    out = set()
    for e in emu.trace:
        if e["kind"] == "list_folder" and e.get("assumed"):
            for entry in e.get("entries") or []:
                out.add((e["path"].rstrip("/"), entry))
    return out


def _generated_re(v: str) -> str:
    """A generated value inside an IOC: `7311` in `/tmp/emu_7311`, not in
    `173110`."""
    return r"(?<![0-9A-Fa-f])" + re.escape(v) + r"(?![0-9A-Fa-f])"


def generic_path(value: str, home: str) -> str:
    """A path as the script wrote it: the fake home folder as ~."""
    if value == home or value.startswith(home + "/"):
        return "~" + value[len(home):]
    return value


def ioc_provenance(emu, iocs: dict) -> dict:
    """For every URL, domain, IP and file path: {value: {"generic", "from"}}.
    `from` is ["script"] when the value contains nothing the emulator or the
    analyst supplied; otherwise the tags of what it contains."""
    injected = _injected(emu)
    assumed = _assumed_entries(emu)
    out = {}
    for key in PROVENANCE_KEYS:
        out[key] = {}
        for value in iocs.get(key, []):
            generic = generic_path(value, emu.mac.home) if key.startswith(("files", "paths")) else value
            for kind, v in getattr(emu, "generated", []):
                if len(v) >= 4:  # shown as {random}, {uuid}: the script's structure, our value
                    generic = re.sub(_generated_re(v), "{" + kind + "}", generic)
            tags = []
            for tag, v in injected:
                if tag.startswith("emulator:"):
                    found = re.search(_generated_re(v), value)
                else:
                    found = re.search(r"(?<![\w.-])" + re.escape(v) + r"(?![\w-])", generic)
                if found and tag not in tags:
                    tags.append(tag)
            for folder, entry in assumed:
                if value == folder + "/" + entry or value.startswith(folder + "/" + entry + "/"):
                    tags.append("assumed")
                    break
            out[key][value] = {"generic": generic, "from": tags or ["script"]}
    return out


def extract_iocs(emu) -> dict:
    texts = []
    for ev in emu.trace:
        if ev["kind"] == "note":  # the emulator's own messages, e.g. the zip's name
            continue
        for key in _SCAN_FIELDS:
            if key == "stdout" and ev.get("answered_by") == "profile":
                continue  # the fake profile's own text (app names, hostnames) is not an IOC
            v = ev.get(key)
            if isinstance(v, str):
                texts.append(v)
            elif isinstance(v, list):
                texts.extend(x for x in v if isinstance(x, str))
    in_events = len(texts)  # the texts after these are strings the script built, not what it did
    texts.extend(_maximal(emu.decoded_strings))

    urls, ips, domains = [], [], []
    used = set()  # URLs in an event: never a fragment
    profile_ip = emu.answers.profile.get("ip")
    for i, t in enumerate(texts):
        for u in _URL.findall(t):
            if "$" in u or "«" in u or "…" in u:
                continue  # not expanded (the expanded form is scanned too), or clipped
            u = u.rstrip(".,'\"")
            _add(urls, u)
            if i < in_events:
                used.add(u)
    urls = _without_fragments(urls, used)
    for u in urls:
        try:
            host = urlparse(u).hostname
        except ValueError:
            host = None
        if host:
            _add(ips if _is_ip(host) else domains, host)
    for t in texts:
        for ip in _IPV4.findall(t):
            if _is_ip(ip) and ip != profile_ip and not ip.startswith(("0.", "127.", "255.")):
                _add(ips, ip)
        for d in _DOMAIN.findall(t):
            if not _is_ip(d):
                _add(domains, d.lower())

    shell = [ev["command"] for ev in emu.trace if ev["kind"] == "shell"]
    files_written = sorted({ev["path"] for ev in emu.trace if ev["kind"] in ("file_write", "file_copy")})
    # reading includes copying: the source of every cp/ditto/mv/Finder duplicate
    files_read = sorted({ev["path"] for ev in emu.trace if ev["kind"] in ("file_read", "load_script")}
                        | {ev["src"] for ev in emu.trace if ev["kind"] == "file_copy" and ev.get("src")})
    # paths the script looked for: folder listings and existence checks (what it targets)
    paths_probed = _dedupe(ev["path"] for ev in emu.trace
                           if ev["kind"] in ("list_folder", "file_check") and ev.get("path"))
    files_executed = _dedupe(ev["path"] for ev in emu.trace if ev["kind"] == "execute")
    return {
        "urls": urls,
        "domains": domains,
        "ips": ips,
        "shell_commands": _dedupe(c for c in shell if "«" not in c),
        # with a part the emulator doesn't know («…»): not the command that runs, but what it is built from
        "shell_commands_partial": _dedupe(c for c in shell if "«" in c),
        "files_written": files_written,
        "files_read": files_read,
        "files_executed": files_executed,
        "paths_probed": paths_probed,
        "apps": list(emu.apps_seen),
    }


def _without_fragments(urls: list, used=()) -> list:
    """Drop a URL that another one continues in the middle of a word: a
    string the script was still building (`http://www.exam` on the way to
    `http://www.example.invalid/x`). A longer URL that continues after a
    separator (`/`, `?`, `&`, …) is a different address: both stay. So does
    a URL in `used`, those the script did something with (`…/up` next to
    `…/upload`)."""
    out = []
    for u in urls:
        if u in used:
            out.append(u)
            continue
        fragment = any(v != u and v.startswith(u) and (v[len(u)].isalnum() or v[len(u)] in "-_.%") and
                       not u.endswith(("/", "?", "&", "=", "#"))
                       for v in urls)
        if not fragment:
            out.append(u)
    return out


def _is_ip(s: str) -> bool:
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


def _add(lst, item):
    if item not in lst:
        lst.append(item)


def _dedupe(items):
    out = []
    for i in items:
        _add(out, i)
    return out


# ---- terminal summary ---------------------------------------------------------

_SHOW = {
    "shell": lambda e: (f"[{e['via']}] " if e.get("via") else "") + f"do shell script {_clip(repr(e['command']), 70)}"
    + _decoded(e) + _reply(e, "stdout"),
    "keystroke": lambda e: f"keystroke {e['text']!r}" + (f" using {', '.join(e['modifiers'])}" if e.get("modifiers") else "")
    + (f"  -> pastes {e['paste']!r}" if "paste" in e else ""),
    "open": lambda e: f"open {e['target']}" + (f" via {e['via']}" if e.get("via") else ""),
    "dialog": lambda e: f"{e.get('form', 'display dialog')} {e.get('text', '')!r}" + _reply(e, "reply"),
    "apple_event": lambda e: f'tell application "{e["app"]}" to {e["command"]}',
    "app_get": lambda e: f'tell application "{e["app"]}" to get {e["specifier"]}' + _reply(e, "value"),
    "file_write": lambda e: f"write {e['path']}" + (f" ({e['size']} bytes)" if e.get("size") is not None else "")
    + (f" via {e['via']}" if e.get("via") else ""),
    "file_read": lambda e: f"read {e['path']}",
    "model_error": lambda e: f"emulator bug in the {e['model']} model, treated as unknown: {e['what']}  ({e['error']})",
    "event_handler": lambda e: f"emulating the {e['handler']!r} event handler (the script has no run handler)",
    "file_open": lambda e: f"open for access {e['path']}" + (" (write)" if e.get("write") else ""),
    "file_copy": lambda e: f"{'move' if e.get('move') else 'copy'} {e['src']} -> {e['path']}",
    "file_delete": lambda e: f"delete {e['path']}",
    "mkdir": lambda e: f"mkdir {e['path']}",
    "chmod": lambda e: f"chmod {e.get('mode')} {e['path']}",
    "network": lambda e: f"{e.get('tool')} " + (f"{e['method']} " if e.get("method") else "")
    + " ".join(e.get("urls") or []) + (f"  headers={e['headers']}" if e.get("headers") else "")
    + (f"  data={e['data']}" if e.get("data") else "") + (f"  form={e['form']}" if e.get("form") else "")
    + ("  (partial)" if e.get("partial") else ""),
    "run_script": lambda e: f"run script ({e.get('via', '')}{', ' + e['language'] if e.get('language') else ''})"
    + (f" {e['path']}" if e.get("path") else "") + (f" {_clip(e['source'], 100)!r}" if e.get("source") else ""),
    "load_script": lambda e: f"load script {e['path']}",
    "log": lambda e: f"log {e['message']!r}" if isinstance(e["message"], str) else f"log {e['message']}",
    "system_attribute": lambda e: f"system attribute {e['name']!r} -> {e.get('value')!r}",
    "system_info": lambda e: "system info",
    "path_to": lambda e: f"path to {e['what']} -> {e['path']}",
    "clipboard_read": lambda e: "the clipboard",
    "clipboard_write": lambda e: f"set the clipboard to {e['value']!r}",
    "objc_call": lambda e: e["call"],
    "loop_cut": lambda e: f"cut {e['loop']!r}: {e['note']}",
    "parse_skipped": lambda e: f"{e['count']} line(s) not parsed, not emulated: " + "; ".join(e["lines"][:3]),
    "forced_branch": lambda e: f"forced {e['taken']} branch of {e['condition']} (#{e['occurrence']})",
    "execute": lambda e: f"run {e['path']} {' '.join(e.get('args') or [])}".rstrip()
    + ("  (a file the script dropped)" if e.get("dropped") else ""),
    "file_check": lambda e: f"{e.get('test', 'exists')} {e['path']} -> {str(e.get('found')).lower()}"
    + (" (assumed)" if e.get("assumed") else "") + (f" via {e['via']}" if e.get("via") else ""),
    "list_folder": lambda e: f"list {e['path']}" + (f" -> {e['entries']}" if e.get("entries") is not None else "")
    + (" (assumed)" if e.get("assumed") else "") + (f" via {e['via']}" if e.get("via") else ""),
    "process_query": lambda e: f"{e.get('via')} {e['pattern']!r} -> {e['found'] or 'no match'}",
    "call_on_unknown": lambda e: e["call"],
    "call_undefined": lambda e: f"{e['handler']}() not found on {e.get('target')}",
    "perform_selector": lambda e: f"{e['call']}({e['selector']!r}) -> {e['handler']}()"
    + ("" if e.get("found") else "  (no such handler)"),
    "error_skipped": lambda e: f"skipped statement after error {e['number']}: {_clip(e['message'], 150)}",
    "command": lambda e: e["command"],
    "assumption": lambda e: f"assumed {e['assumed']} for unknown condition {_clip(e['condition'], 100)}",
    "uncaught_error": lambda e: f"uncaught error {e['number']}: {e['message']}" + _gap(e),
    "caught_error": lambda e: f"the script's try caught error {e['number']}: {e['message']}" + _gap(e),
    "emulator_error": lambda e: f"emulator error: {e['error']}",
    "stop": lambda e: f"stopped: {e['reason']}",
}

_QUIET = {"error_raised", "delay", "use", "note", "system_info"}


def _reply(e, key):
    if e.get("answered_by") == "unanswered":
        return "  -> «unanswered»"
    if key in e and e[key] is not None:
        return f"  -> {_clip(repr(e[key]), 160)}  [{e.get('answered_by', '')}]"
    return ""


def _decoded(e) -> str:
    """The decoded script or the expanded commands of a shell event."""
    if e.get("decoded"):
        return "\n" + " " * 23 + "decoded: " + _clip(_oneline("  ⏎ ".join(e["decoded"])), 400)
    if e.get("expanded"):
        return "\n" + " " * 23 + "expanded: " + _clip(_oneline("; ".join(e["expanded"])), 400)
    return ""


def _oneline(s: str) -> str:
    return re.sub(r"\s*\n\s*", " ⏎ ", s.strip())


def _clip(s, n):
    s = str(s)
    return s if len(s) <= n else s[:n] + "…"


# ---- text for a terminal -----------------------------------------------------

# C0 and C1 controls but tab and newline, DEL, and the characters that reorder text
_CONTROL = re.compile("[\x00-\x08\x0b-\x1f\x7f-\x9f\u200e\u200f\u202a-\u202e\u2066-\u2069]")


def printable(text: str) -> str:
    """`text` for a terminal: its control characters as escapes (`\\x84`,
    `\\x1b`). A script's own strings can hold them (an obfuscated literal,
    an escape sequence) and a terminal obeys them: the cursor moves, lines
    break, text is hidden or recoloured."""
    return _CONTROL.sub(lambda m: m.group(0).encode("unicode_escape").decode(), text)


# ---- defanging ---------------------------------------------------------------

_SCHEMES = {"http": "hxxp", "https": "hxxps", "ftp": "fxp"}


def defang_host(host: str) -> str:
    """`midas-shell.xyz` -> `midas-shell[.]xyz`, `1.2.3.4` -> `1[.]2[.]3[.]4`.

    Idempotent: already-defanged dots are left alone."""
    return re.sub(r"(?<!\[)\.(?!\])", "[.]", host)


def defang_url(url: str) -> str:
    """`https://a.b/c.d` -> `hxxps://a[.]b/c.d`: scheme and host only."""
    m = re.match(r"(?i)^([a-z][a-z0-9+.-]*)://([^/?#]*)(.*)$", url, re.S)
    if not m:
        return url
    scheme, host, rest = m.groups()
    return f"{_SCHEMES.get(scheme.lower(), scheme)}://{defang_host(host)}{rest}"


def defang_iocs(iocs: dict) -> dict:
    out = dict(iocs)
    out["urls"] = [defang_url(u) for u in iocs["urls"]]
    out["domains"] = [defang_host(d) for d in iocs["domains"]]
    out["ips"] = [defang_host(i) for i in iocs["ips"]]
    return out


def defang_text(text: str, iocs: dict) -> str:
    """Every URL, domain and IP of `iocs` in `text`, defanged; and any
    other http(s)/ftp scheme (e.g. a URL with unexpanded `$e`)."""
    for u in sorted(iocs["urls"], key=len, reverse=True):
        text = text.replace(u, defang_url(u))
    for h in sorted(iocs["domains"] + iocs["ips"], key=len, reverse=True):
        text = re.sub(r"(?<![\w.-])" + re.escape(h) + r"(?![\w-])", defang_host(h), text)
    # any other URL (not in the IOC list yet, e.g. in the live interactive trace)
    return _URL.sub(lambda m: defang_url(m.group(0)), text)


def format_event(e: dict, verbose: bool = False):
    """One trace line (None for events hidden unless verbose)."""
    if e["kind"] in _QUIET and not verbose:
        return None
    show = _SHOW.get(e["kind"])
    text = show(e) if show else f"{e['kind']} " + ", ".join(
        f"{k}={_clip(v, 80)}" for k, v in e.items() if k not in ("seq", "kind", "handler", "source") and v is not None
    )
    where = f"  [{e['handler']}]" if e.get("handler") and verbose else ""
    return f"{e['seq']:4d}  {e['kind']:<16} {text if e['kind'] == 'shell' else _clip(text, 300)}{where}"


def _gap(e: dict) -> str:
    return "  (may be an emulator gap)" if e.get("gap") else ""


def not_emulated(report: dict) -> dict:
    """What the script used that the emulator has no model for, so that a
    report that looks complete isn't taken for one: {area: [{name, count}]}.

    - `shell`: programs and shell syntax the mini shell doesn't model (not
      downloads, or commands unknown only because their input was);
    - `objc`: AppleScriptObjC methods with no rule (`Class method`);
    - `apps`: per application, commands and properties nothing answered;
    - `errors`: errors of a kind the emulator raises when it has no rule for
      what the script did (`gap` in the trace). A script's own `try` hides
      them, and the script then takes its error path.

    Their results are unknown, so the script may do more on a real Mac."""
    found: dict = {}

    def add(area, name, app=None):
        names = found.setdefault(area, {}) if app is None else found.setdefault(area, {}).setdefault(app, {})
        names[name] = names.get(name, 0) + 1

    ran = {posixpath.basename(p) for p in report["iocs"].get("files_executed") or []}  # its own files, not programs
    for e in report["events"]:
        kind = e["kind"]
        if kind == "shell" and _shell_gap(e.get("unhandled")) and e["unhandled"] not in ran:
            add("shell", _clip(e["unhandled"], 60))
        elif kind == "objc_call" and e.get("unmodelled"):
            add("objc", e["unmodelled"])
        elif kind == "apple_event" and e.get("unmodelled"):
            add("apps", _clip(_oneline(e["command"]), 80), e["app"])
        elif kind == "app_get" and e.get("answered_by") == "unanswered":
            add("apps", _clip("get " + _oneline(e["specifier"]), 80), e["app"])
        elif kind in ("caught_error", "uncaught_error") and e.get("gap"):
            add("errors", _clip(str(e["message"]), 100))

    def listed(names):
        return [{"name": n, "count": c} for n, c in names.items()]

    return {area: {app: listed(n) for app, n in names.items()} if area == "apps" else listed(names)
            for area, names in found.items()}


def warnings(report: dict) -> list:
    """`not_emulated` in a line or two, for the end of the short report."""
    gaps = report.get("not_emulated") or {}
    counts = [f"{len(gaps[a])} {what}" for a, what in (("shell", "shell command(s)"), ("objc", "ObjC method(s)")) if a in gaps]
    counts += [f"{len(items)} {app} request(s)" for app, items in sorted((gaps.get("apps") or {}).items())]
    out = []
    if counts:
        out.append(f"not emulated: {', '.join(counts)}. Their results are unknown, so the script may do more on a "
                   "real Mac. -v lists them.")
    if "errors" in gaps:
        out.append(f"{len(gaps['errors'])} error(s) may be emulator gaps, not what a real Mac would do: the script "
                   "may have taken an error path it wouldn't take there. -v lists them.")
    return out


def _shell_gap(reason) -> bool:
    """A shell command left unanswered because the mini shell has no model
    for it: not a download, and not one whose input was already unknown."""
    if not reason or reason in ("emulator error", "curl", "wget"):  # a bug is a model_error; a download isn't run
        return False
    return not reason.startswith("download ") and "unknown" not in reason


def next_steps(report: dict, used: dict) -> list:
    """Hints for the next run, from what this one ran into. `used` says
    which options were on: brute_force, assume_files, keep_going,
    interactive, answers."""
    hints = []
    events = report["events"]
    status = report["status"] or ""
    if status == "error" and not used.get("keep_going"):
        err = next((e for e in reversed(events) if e["kind"] == "uncaught_error"), {})
        hints.append(f"It stopped at an error nothing caught ({_clip(str(err.get('message', '')), 80)}): "
                     "-k skips it and goes on, though the real script would stop there.")
    if status.startswith("stopped: step"):
        hints.append("It ran out of steps: raise --max-steps.")
    assumed = {e.get("condition") for e in events if e["kind"] == "assumption"}
    if assumed and not used.get("brute_force"):
        hints.append(f"{len(assumed)} unknown condition(s) were guessed: --brute-force explores both "
                     "sides (and gets past anti-analysis checks), or answer them with -i or [[conditions]].")
    missing = {e.get("path") for e in events if e["kind"] in ("file_check", "list_folder", "file_read")
               and (e.get("found") is False or e.get("answered_by") == "unanswered")}
    missing -= set(report["iocs"].get("files_written") or [])  # checked, then created by the script
    if missing and not used.get("assume_files"):
        hints.append(f"It looked for {len(missing)} file(s) or folder(s) that aren't on the fake disk: "
                     "--assume-files pretends they exist (or add them under [filesystem] in an answers file).")
    bugs = sum(1 for e in events if e["kind"] == "model_error")
    if bugs:
        hints.append(f"{bugs} call(s) hit an emulator bug and were treated as unknown (model_error in the trace): "
                     "the results after them may be incomplete. Please report them.")
    if report["unanswered"]:
        hints.append(f"{len(report['unanswered'])} question(s) are unanswered: --answers answers.toml "
                     "--update-answers adds them to that file with the value \"?\"; replace the ones you know "
                     "and run again (or use -i).")
    return hints


def format_text(report: dict, verbose: int = 0, defang: str = "iocs") -> str:
    """The terminal summary: the IOCs last, so they're what the terminal
    shows. `verbose`, the number of `-v`s:

    - 0: the dropped files and the IOCs;
    - 1: the trace before them;
    - 2: everything. The decoded strings, the unanswered questions and the
      next steps too; every trace event, with its handler; every IOC's
      origin (below 2, only an origin that isn't the script itself: a value
      of the fake Mac, a reply).

    `defang`: "iocs" (the IOC section and what the dropped files hold), "all"
    (every IOC anywhere in the text) or "none". With --brute-force the trace and the dropped files are
    the deepest run's; the IOCs are those of every explored path."""
    raw_iocs = report["iocs"]
    iocs = raw_iocs if defang == "none" else defang_iocs(raw_iocs)
    level, verbose = int(verbose), int(verbose) >= 2
    lines = []
    if level >= 1:
        lines += [f"status: {report['status']}   steps: {report['steps']}", "", "== Trace =="]
        for e in report["events"]:
            line = format_event(e, verbose)
            if line is not None:
                lines.append(line)
    if report["decoded_strings"] and verbose:
        lines += ["", "== Decoded strings =="]
        lines += [f"  {_clip(repr(s), 200)}" for s in report["decoded_strings"][:50]]
        if len(report["decoded_strings"]) > 50:
            lines.append(f"  … {len(report['decoded_strings']) - 50} more (see --json)")
    if report["dropped_files"]:
        lines += ["", "== Dropped files =="]
        # what a file holds is defanged like the IOCs; its path is left as it is
        shown = (lambda t: t) if defang == "none" else (lambda t: defang_text(t, raw_iocs))
        for f in report["dropped_files"]:
            gone = "  (deleted by the script)" if f.get("deleted") else ""
            if "data" in f and f["type"] in ("text", "HTML", "XML", "script"):
                lines.append(f"  {f['path']}  {f['size']} bytes  {f['type']}  sha256 {f['sha256']}{gone}")
                lines.append(f"      {shown(_clip(_peek(f['data']), 100))!r}")
            elif "data" in f:
                lines.append(f"  {f['path']}  {f['size']} bytes  {f['type']}  sha256 {f['sha256']}{gone}")
            else:
                lines.append(f"  {f['path']}  {shown(f['content']['unknown'])}{gone}")
    if defang == "all":
        lines = [defang_text(ln, raw_iocs) for ln in lines]

    summary = ["", "== IOCs =="]
    if verbose:
        summary.append(
            "(origin: script = from the script; profile: = a value of the fake Mac; answers / interactive "
            "= your replies; assumed = --assume-files; forced = only on a brute-forced branch. ~ is the "
            "fake home folder)")
    prov = report.get("ioc_provenance") or {}
    # the commands first: they are the long ones, and the end is what the terminal shows
    for key in ("shell_commands", "shell_commands_partial", "urls", "domains", "ips", "files_written", "files_read",
                "files_executed", "paths_probed", "apps"):
        found = [(value, display, prov.get(key, {}).get(value))
                 for value, display in zip(raw_iocs.get(key, []), iocs.get(key, []))]
        if not found:
            continue
        summary.append(f"{key}:")
        shown = []
        limit = len(found) if key.startswith("shell_commands") else 60  # every command: they are what it did
        for value, display, info in found[:limit]:
            if key.startswith("shell_commands"):
                display = _clip(_oneline(display if defang == "none" else defang_text(display, raw_iocs)), 1000)
            text = info["generic"] if info and key.startswith(("files", "paths")) else display
            tags = [t for t in (info["from"] if info else []) if verbose or t not in ("script", "forced")]
            shown.append((text, ", ".join(tags)))
        width = min(max((len(t) for t, _ in shown), default=0), 90)
        summary += [f"  {t:<{width}}  {o}".rstrip() for t, o in shown]
        if len(found) > limit:
            summary.append(f"  … {len(found) - limit} more (see --json)")
    gaps = (report.get("not_emulated") or {}) if level >= 1 else {}
    if gaps:
        summary += ["", "== Not emulated ==",
                    "(no model for these, so their results are unknown: the script may do more on a real Mac)"]
        groups = [(a, gaps[a]) for a in ("shell", "objc") if a in gaps] + sorted((gaps.get("apps") or {}).items())
        if "errors" in gaps:
            groups.append(("errors that may be emulator gaps", gaps["errors"]))
        for title, items in groups:
            summary.append(f"{title}:")
            summary += [f"  {i['name']}" + (f"  (x{i['count']})" if i["count"] > 1 else "") for i in items[:15]]
            if len(items) > 15:
                summary.append(f"  … {len(items) - 15} more (see --json)")
    if report["unanswered"] and verbose:
        summary += ["", "== Unanswered =="]
        for q in report["unanswered"]:
            app = f" [{q['app']}]" if q.get("app") else ""
            summary.append(f"  {q['kind']:<16}{app} {_clip(q['key'], 200)}")
    if report.get("next_steps") and verbose:
        summary += ["", "== Next steps =="]
        summary += [f"  - {h}" for h in report["next_steps"]]
    summary += ["", f"status: {report['status']}   steps: {report['steps']}"]
    if not level:
        summary += [f"warning: {w}" for w in report.get("warnings") or []]
    if not verbose:
        more = [f"{len(items)} {what}" for items, what in (
            (report["decoded_strings"], "decoded string(s)"), (report["unanswered"], "unanswered question(s)"),
            (report.get("next_steps"), "next step(s)")) if items]
        hints = ([] if level else ["-v shows the trace"]) + ([f"-vv also shows: {', '.join(more)}"] if more else [])
        if hints:
            summary.append(f"({'; '.join(hints)})")
    if defang == "all":
        summary = [defang_text(ln, raw_iocs) for ln in summary]
    return printable("\n".join(lines + summary).lstrip("\n"))


def _peek(data: bytes) -> str:
    try:
        return data[:120].decode("utf-8")
    except UnicodeDecodeError:
        return data[:60].hex()


def report_json(report: dict, verbose: int = 2) -> dict:
    """The report with bytes made JSON-safe. `verbose` is what `--json`
    prints for that many `-v`s, as the text report does:

    - 0: the status, the dropped files (path, size, hash, type: not their
      content) and the IOCs;
    - 1: the trace (`events`) too;
    - 2, the default here: everything."""
    out = dict(report)
    files = []
    for f in report["dropped_files"]:
        f = dict(f)
        if "data" in f:
            data = f.pop("data")
            try:
                f["text"] = data.decode("utf-8")
            except UnicodeDecodeError:
                f["hex"] = data.hex()
        files.append(f)
    out["dropped_files"] = files
    out["iocs_defanged"] = defang_iocs(report["iocs"])
    if verbose >= 2:
        return out
    keys = ("status", "steps", "warnings") + (("not_emulated", "events") if verbose else ()) + ("dropped_files", "iocs")
    out = {k: out[k] for k in keys if k in out}
    hidden = ("text", "hex") if verbose else ("text", "hex", "events")  # `events`: the trace's numbers
    out["dropped_files"] = [{k: v for k, v in f.items() if k not in hidden} for f in files]
    return out
