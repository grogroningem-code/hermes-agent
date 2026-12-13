"""Which browser_exec scripts only drive the browser, so they run without an approval (#157913).

The harness runs a script with ``exec(code, globals())`` in its ``run`` module. That namespace also holds
``os``, ``sys``, ``urllib.request``, the harness's admin functions (``run_update``, ``restart_daemon``, ...) and
every public name of the workspace ``agent_helpers.py``. A script inside the subset below reaches none of them:
it calls the harness helpers by name and computes with a few builtins and pure modules. Anything else, and
anything this check cannot read, takes the approval gate. It is an allowlist and fails closed.

A name the script binds is checked too: ``if 0: eval = 1`` binds ``eval`` without running, so a later
``eval(...)`` would reach the builtin. A script may therefore bind no name the namespace or the builtins
already hold, and assign no attribute (``json.dumps = hook`` would run inside the harness's own IPC). A URL
must be written out as an http(s) address: ``file://`` opens host files in ``http_get`` and in the browser.

An approved ``agent_helpers.py`` is held to a plain module level (imports, undecorated functions, constants),
so every public name it defines can be listed, and may redefine no name the harness or Python uses (the
harness copies its names over its own helpers' globals) unless it imports the very same thing (``import os``).
"""
from __future__ import annotations

import ast
import builtins
from typing import Optional

from browser.exec_fast_path_names import _harness_bindings, _workspace_helper_names

# Called by name only: passing one around (`f = cdp; f(...)`, `map(cdp, ...)`) would skip the argument checks.
_HELPERS = frozenset({
    "goto_url", "page_info", "click_at_xy", "type_text", "fill_input", "press_key", "scroll", "capture_screenshot",
    "list_tabs", "current_tab", "activate_tab", "switch_tab", "new_tab", "close_tab", "ensure_real_tab",
    "iframe_target", "wait", "wait_for_load", "wait_for_element", "wait_for_network_idle", "js", "dispatch_key",
    "http_get", "cdp", "drain_events"})
_BUILTINS = frozenset({
    "print", "len", "range", "str", "int", "float", "bool", "list", "dict", "set", "tuple", "enumerate", "zip",
    "sorted", "min", "max", "sum", "any", "all", "abs", "round", "isinstance", "repr", "reversed", "map", "filter",
    "next", "None", "True", "False", "Exception", "TimeoutError", "KeyError", "ValueError", "IndexError",
    "RuntimeError", "TypeError", "AttributeError", "StopIteration"})
# The harness pre-imports json, time and math; `import re` and `import urllib.parse` bind the rest.
_PREIMPORTED = frozenset({"json", "time", "math"})
_MODULE_ATTRS = {
    "json": frozenset({"loads", "dumps"}),
    "time": frozenset({"sleep", "time", "monotonic"}),
    "math": frozenset({"ceil", "floor"}),
    "re": frozenset({"search", "findall", "finditer", "fullmatch", "escape", "match", "sub", "split", "compile",
                     "IGNORECASE", "I", "S", "M", "DOTALL"}),
    "urllib.parse": frozenset({"quote", "quote_plus", "unquote", "urlencode", "urlparse", "urljoin", "parse_qs"}),
}
# Methods on values the script holds (str, list, dict, set, re.Match). No format/format_map: a format field
# walks attributes the AST never sees.
_METHODS = frozenset({
    "get", "keys", "values", "items", "append", "extend", "insert", "pop", "copy", "update", "setdefault", "split",
    "rsplit", "splitlines", "strip", "lstrip", "rstrip", "join", "lower", "upper", "title", "replace", "startswith",
    "endswith", "find", "rfind", "index", "count", "encode", "decode", "isdigit", "isalpha", "group", "groups",
    "sort", "remove", "clear", "zfill", "ljust", "rjust", "removeprefix", "removesuffix", "start", "end", "span",
    "add", "discard", "fromkeys", "isupper", "islower", "isspace", "isalnum", "casefold", "partition", "rpartition",
    "capitalize", "center"})
_CDP_SAFE = ("DOM.", "Accessibility.", "Input.", "Runtime.evaluate", "Page.navigate", "Page.reload",
             "Page.getLayoutMetrics", "Page.captureScreenshot", "Page.bringToFront", "Emulation.", "Target.getTargets",
             "Target.activateTarget", "Network.getCookies", "Page.getFrameTree", "CSS.")
# Inside the safe domains, these hand host files to the page, as upload_file does.
_CDP_HOST_FILES = frozenset({"DOM.setFileInputFiles", "DOM.getFileInfo", "Input.dispatchDragEvent",
                             "Input.setInterceptDrags"})
_BANNED_NODES = (ast.ClassDef, ast.Global, ast.Nonlocal, ast.With, ast.AsyncWith, ast.AsyncFunctionDef, ast.Await,
                 ast.AsyncFor, ast.Yield, ast.YieldFrom, ast.Delete, ast.Match,
                 *filter(None, [getattr(ast, "TypeAlias", None)]))  # `type X = ...` is Python 3.12+
_MAX_CODE_CHARS = 64 * 1024
# Helpers whose first argument (or url=) is a URL; cdp's is its url= parameter.
_URL_HELPERS = frozenset({"goto_url", "new_tab", "http_get"})


def harness_only_reason(code: str, workspace_helpers: Optional[bytes]) -> Optional[str]:
    """None when ``code`` only drives the browser through the harness helpers; else the first reason it might not.
    ``workspace_helpers``: the bytes of the workspace ``agent_helpers.py`` the harness will import, None when absent."""
    if len(code) > _MAX_CODE_CHARS:
        return "too long to check"
    try:
        tree = ast.parse(code)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return "cannot be parsed"
    harness = _harness_bindings()
    if harness is None:
        return "the harness namespace cannot be listed"
    namespace = frozenset(harness)
    if workspace_helpers is not None:
        helpers = _workspace_helper_names(workspace_helpers)
        if helpers is None:
            return "agent_helpers.py does more at import than define functions, import modules and set constants"
        roots = {name.split(".")[0] for name in _MODULE_ATTRS}
        used = namespace | set(dir(builtins)) | _HELPERS | _BUILTINS | roots
        # Rebinding a name to the import the harness made of it (or, for a module root, the module) changes nothing.
        if clash := sorted(name for name, keys in helpers.items() if name in used and (
                None in keys or keys != harness.get(name, {("import", name)} if name in roots else set()))):
            return f"agent_helpers.py redefines {clash[0]}, which the harness or the script uses"
        namespace = namespace | frozenset(helpers)
    try:
        return _first_escape(tree, namespace)
    except RecursionError:
        return "nested too deeply to check"


def _first_escape(tree: ast.Module, namespace: frozenset[str]) -> Optional[str]:
    modules = set(_PREIMPORTED)
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            return f"from {node.module} import"
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.asname or alias.name not in _MODULE_ATTRS:
                    return f"import {alias.name}"
                modules.add(alias.name)
    bound = _bound_names(tree)
    if shadowing := sorted(bound & (namespace | set(dir(builtins)))):
        return f"binds {shadowing[0]}, a name the harness or Python already defines"
    if dunder := sorted(name for name in bound if name.startswith("__")):
        return f"binds {dunder[0]}"  # a module hook such as __getattr__ that host code calls later
    known = _HELPERS | _BUILTINS | {name.split(".")[0] for name in modules} | bound
    called = {id(node.func) for node in ast.walk(tree) if isinstance(node, ast.Call)}
    for node in ast.walk(tree):
        if isinstance(node, _BANNED_NODES):
            return type(node).__name__
        if isinstance(node, (ast.FunctionDef, ast.Lambda)) and getattr(node, "decorator_list", None):
            return "decorator"
        if isinstance(node, ast.Name):
            if node.id.startswith("__") or node.id not in known:
                return f"name {node.id}"
            if node.id in _HELPERS and id(node) not in called:
                return f"{node.id} used as a value"
        elif reason := (_attribute_escape(node, modules) if isinstance(node, ast.Attribute)
                        else _call_escape(node) if isinstance(node, ast.Call) else None):
            return reason
    return None


def _attribute_escape(node: ast.Attribute, modules: set[str]) -> Optional[str]:
    if not isinstance(node.ctx, ast.Load):
        return f"assigns .{node.attr}"
    if node.attr.startswith("_"):
        return f"attribute {node.attr}"
    dotted = _dotted(node.value)
    if dotted == "urllib":
        return None if node.attr == "parse" and "urllib.parse" in modules else f"urllib.{node.attr}"
    if dotted in modules:
        return None if node.attr in _MODULE_ATTRS[dotted] else f"{dotted}.{node.attr}"
    return None if node.attr in _METHODS else f".{node.attr}"


def _call_escape(node: ast.Call) -> Optional[str]:
    if any(keyword.arg is None for keyword in node.keywords):
        return "**kwargs"
    name = node.func.id if isinstance(node.func, ast.Name) else None
    if name == "cdp":
        method = node.args[0] if node.args else None
        if not (isinstance(method, ast.Constant) and isinstance(method.value, str)
                and method.value.startswith(_CDP_SAFE) and method.value not in _CDP_HOST_FILES):
            return "cdp method"
    if name == "capture_screenshot" and (node.args or any(keyword.arg == "path" for keyword in node.keywords)):
        return "screenshot path"
    url = next((keyword.value for keyword in node.keywords if keyword.arg == "url"), None)
    if name in _URL_HELPERS and node.args:
        url = node.args[0]
    if (name in _URL_HELPERS or name == "cdp") and url is not None and not _http_literal(url):
        return "a URL not written out as an http(s) address"
    return None


def _http_literal(node: ast.expr) -> bool:
    """The expression is a str that starts with a literal http:// or https:// (an f-string or a concatenation
    may compute the rest), or is ``about:blank``."""
    if isinstance(node, ast.Constant) and node.value == "about:blank":
        return True
    head = node
    while isinstance(head, (ast.JoinedStr, ast.BinOp)):
        if isinstance(head, ast.JoinedStr):
            head = head.values[0] if head.values else None
        elif isinstance(head.op, ast.Add):
            head = head.left
        else:
            return False
    return (isinstance(head, ast.Constant) and isinstance(head.value, str)
            and head.value.lower().startswith(("http://", "https://")))


def _dotted(node: ast.expr) -> Optional[str]:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute) and (base := _dotted(node.value)) is not None:
        return f"{base}.{node.attr}"
    return None


def _bound_names(tree: ast.Module) -> set[str]:
    """Every name the script binds (imports aside, which are checked on their own)."""
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            names.add(node.id)
        elif isinstance(node, (ast.FunctionDef, ast.Lambda)):
            if isinstance(node, ast.FunctionDef):
                names.add(node.name)
            args = node.args
            names.update(arg.arg for arg in [*args.posonlyargs, *args.args, *args.kwonlyargs,
                                             *filter(None, (args.vararg, args.kwarg))])
        elif isinstance(node, ast.ExceptHandler) and node.name:
            names.add(node.name)
    return names
