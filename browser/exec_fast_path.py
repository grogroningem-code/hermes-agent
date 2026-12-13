"""Which browser_exec scripts only drive the browser, so they run without an approval (#157913).

The harness runs a script with ``exec(code, globals())`` in its ``run`` module. That namespace also holds
``os``, ``sys``, ``urllib.request``, the harness's admin functions (``run_update``, ``restart_daemon``, ...) and
every public name of the workspace ``agent_helpers.py``. A script inside the subset below reaches none of them:
it calls the harness helpers by name and computes with a few builtins and pure modules. Anything else, and
anything this check cannot read, takes the approval gate. It is an allowlist and fails closed.

A name the script binds is checked too: ``if 0: eval = 1`` binds ``eval`` without running, so a later
``eval(...)`` would reach the builtin. A script may therefore bind no name the namespace or the builtins
already hold.
"""
from __future__ import annotations

import ast
import builtins
import functools
import importlib.util
from pathlib import Path
from typing import Optional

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
# A module that can define names this check cannot list: its namespace is unknown.
_DYNAMIC_NAMES = frozenset({"globals", "vars", "locals", "setattr", "getattr", "exec", "eval", "compile"})
_DYNAMIC_ATTRS = frozenset({"modules", "f_globals", "f_locals", "currentframe"})


def harness_only_reason(code: str, workspace_helpers: Optional[bytes]) -> Optional[str]:
    """None when ``code`` only drives the browser through the harness helpers; else the first reason it might not.
    ``workspace_helpers``: the bytes of the workspace ``agent_helpers.py`` the harness will import, None when absent."""
    if len(code) > _MAX_CODE_CHARS:
        return "too long to check"
    try:
        tree = ast.parse(code)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return "cannot be parsed"
    namespace = _harness_names()
    if namespace is None:
        return "the harness namespace cannot be listed"
    if workspace_helpers is not None:
        helpers = _workspace_helper_names(workspace_helpers)
        if helpers is None:
            return "agent_helpers.py can define names this check cannot list"
        namespace = namespace | helpers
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
        elif isinstance(node, ast.Attribute) and (reason := _attribute_escape(node, modules)):
            return reason
        elif isinstance(node, ast.Call) and (reason := _call_escape(node)):
            return reason
    return None


def _attribute_escape(node: ast.Attribute, modules: set[str]) -> Optional[str]:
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
    return None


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


@functools.cache
def _harness_names() -> Optional[frozenset[str]]:
    """The module-level names of the harness ``run`` namespace (``run.py`` plus the ``helpers`` it star-imports), read
    from the installed package's source; None when it cannot be found or read."""
    spec = importlib.util.find_spec("browser_harness")
    if spec is None or not spec.submodule_search_locations:
        return None
    package = Path(next(iter(spec.submodule_search_locations)))
    try:
        run, helpers = (ast.parse((package / name).read_text(encoding="utf-8")) for name in ("run.py", "helpers.py"))
    except (OSError, SyntaxError, ValueError):
        return None
    exported = {name for name in _module_names(helpers, allow_dynamic=True) or () if not name.startswith("_")}
    names = _module_names(run, allow_dynamic=True, star=exported)
    return None if names is None else frozenset(names)


def _workspace_helper_names(source: bytes) -> Optional[frozenset[str]]:
    """The public names ``agent_helpers.py`` puts into the harness namespace; None when it can define names this
    check cannot list."""
    try:
        tree = ast.parse(importlib.util.decode_source(source))
    except (SyntaxError, ValueError, UnicodeDecodeError, LookupError, RecursionError, MemoryError):
        return None
    names = _module_names(tree, allow_dynamic=False)
    return None if names is None else frozenset(name for name in names if not name.startswith("_"))


def _module_names(tree: ast.Module, *, allow_dynamic: bool, star: frozenset[str] | set[str] = frozenset()
                  ) -> Optional[set[str]]:
    """The names a module defines at module level (over-approximated: every binding outside function and class
    bodies, plus ``global`` declarations). None when ``allow_dynamic`` is off and the module can define names by
    other means (``globals()``, ``setattr``, ``sys.modules``, a dunder, ``exec``), or for a ``*`` import that is not
    ``star``."""
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Global):
            names.update(node.names)
        elif not allow_dynamic and (
                (isinstance(node, ast.Name) and (node.id in _DYNAMIC_NAMES or node.id.startswith("__")))
                or (isinstance(node, ast.Attribute) and (node.attr in _DYNAMIC_ATTRS or node.attr.startswith("__")))):
            return None

    def visit(body: list[ast.stmt]) -> bool:
        for statement in body:
            for node in _module_level_nodes(statement):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    names.add(node.name)
                elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
                    names.add(node.id)
                elif isinstance(node, ast.ExceptHandler) and node.name:
                    names.add(node.name)
                elif isinstance(node, (ast.MatchAs, ast.MatchStar)) and node.name:
                    names.add(node.name)
                elif isinstance(node, ast.MatchMapping) and node.rest:
                    names.add(node.rest)
                elif isinstance(node, (ast.Import, ast.ImportFrom)):
                    for alias in node.names:
                        if alias.name == "*":
                            if not star:
                                return False
                            names.update(star)
                        else:
                            names.add(alias.asname or alias.name.split(".")[0])
        return True

    return names if visit(tree.body) else None


def _module_level_nodes(statement: ast.stmt):
    """``statement`` and the nodes under it that run at module level: not the bodies of functions, lambdas and
    classes (their own names still count)."""
    stack: list[ast.AST] = [statement]
    while stack:
        node = stack.pop()
        yield node
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            stack.extend([*node.decorator_list, *node.args.defaults, *filter(None, node.args.kw_defaults)]
                         if not isinstance(node, ast.Lambda) else [*node.args.defaults,
                                                                     *filter(None, node.args.kw_defaults)])
        elif isinstance(node, ast.ClassDef):
            stack.extend([*node.decorator_list, *node.bases, *node.keywords])
        else:
            stack.extend(ast.iter_child_nodes(node))
