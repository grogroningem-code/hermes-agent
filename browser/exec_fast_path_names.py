"""The names a browser_exec script finds in the harness namespace, for ``exec_fast_path``.

Read from source, never imported: the installed harness's ``run.py`` and the ``helpers`` it star-imports, and the
workspace ``agent_helpers.py``, whose public names the harness copies over its helpers' globals. Each name comes
with how it is bound (``_bind``), so a helpers file that imports the very thing the harness imports is told apart
from one that replaces it.
"""
from __future__ import annotations

import ast
import functools
import importlib.util
from pathlib import Path
from typing import Optional


def _harness_names() -> Optional[frozenset[str]]:
    bindings = _harness_bindings()
    return None if bindings is None else frozenset(bindings)


@functools.cache
def _harness_bindings() -> Optional[dict[str, set]]:
    """The module-level names of the harness ``run`` namespace (``run.py`` plus the ``helpers`` it star-imports), read
    from the installed package's source, each with how it is bound (see ``_bind``); None when it cannot be read."""
    spec = importlib.util.find_spec("browser_harness")
    if spec is None or not spec.submodule_search_locations:
        return None
    package = Path(next(iter(spec.submodule_search_locations)))
    try:
        run, helpers = (ast.parse((package / name).read_text(encoding="utf-8")) for name in ("run.py", "helpers.py"))
    except (OSError, SyntaxError, ValueError):
        return None
    exported = {name: keys for name, keys in (_module_names(helpers) or {}).items() if not name.startswith("_")}
    return _module_names(run, star=exported)


def _bind(names: dict[str, set], name: str, key: Optional[tuple[str, ...]] = None) -> None:
    """Record how ``name`` is bound: an absolute import as ("import", module) or ("from", module, name), anything
    else as None."""
    names.setdefault(name, set()).add(key)


def _bind_import(names: dict[str, set], node: ast.Import | ast.ImportFrom, alias: ast.alias) -> None:
    if isinstance(node, ast.Import):
        module = alias.name if alias.asname else alias.name.split(".")[0]
        _bind(names, alias.asname or module, ("import", module))
    else:
        _bind(names, alias.asname or alias.name, None if node.level else ("from", node.module or "", alias.name))


def _workspace_helper_names(source: bytes) -> Optional[dict[str, set]]:
    """The public names ``agent_helpers.py`` puts into the harness namespace, each with how it is bound; None unless
    its module level is plain: it binds names only by imports, defs and assignments to plain names, so all of
    them are listed. What its imports and values do when it loads is what was approved with these bytes. Its
    function bodies run only when called, and a script cannot call them: they are unknown names to it, and they
    may not replace a name the harness calls."""
    try:
        tree = ast.parse(importlib.util.decode_source(source))
        names: dict[str, set] = {}
        plain = _plain_statements(tree.body, names)
    except (SyntaxError, ValueError, UnicodeDecodeError, LookupError, RecursionError, MemoryError):
        return None
    return {name: keys for name, keys in names.items() if not name.startswith("_")} if plain else None


def _plain_statements(body: list[ast.stmt], names: dict[str, set]) -> bool:
    for statement in body:
        if isinstance(statement, (ast.Import, ast.ImportFrom)):
            if any(alias.name == "*" for alias in statement.names):
                return False
            for alias in statement.names:
                _bind_import(names, statement, alias)
        elif isinstance(statement, ast.FunctionDef):
            args = statement.args
            evaluated = [*args.defaults, *args.kw_defaults, statement.returns,
                         *(arg.annotation for arg in [*args.posonlyargs, *args.args, *args.kwonlyargs,
                                                      *filter(None, (args.vararg, args.kwarg))])]
            if (statement.decorator_list or getattr(statement, "type_params", None)
                    or not all(_inert(node) for node in evaluated if node is not None)):
                return False
            _bind(names, statement.name)
        elif isinstance(statement, (ast.Assign, ast.AnnAssign)):
            targets = statement.targets if isinstance(statement, ast.Assign) else [statement.target]
            bound = [target.id for target in targets if isinstance(target, ast.Name)]
            if len(bound) != len(targets) or not _inert(statement.value) or (
                    isinstance(statement, ast.AnnAssign) and not _inert(statement.annotation)):
                return False
            for name in bound:
                _bind(names, name)
        elif isinstance(statement, ast.Try):
            for handler in statement.handlers:
                if handler.type is not None and not _inert(handler.type):
                    return False
                if handler.name:
                    _bind(names, handler.name)
                if not _plain_statements(handler.body, names):
                    return False
            if not all(_plain_statements(part, names)
                       for part in (statement.body, statement.orelse, statement.finalbody)):
                return False
        elif not (isinstance(statement, ast.Pass)
                  or (isinstance(statement, ast.Expr) and isinstance(statement.value, ast.Constant))):
            return False
    return True


def _inert(node: Optional[ast.expr]) -> bool:
    """``node`` binds no name and calls nothing itself: a literal, a name, a dotted name, a subscript (``list[str]``)
    or a ``|`` of those. An imported object's own hooks (``__getitem__``, a module ``__getattr__``) may still run,
    as they may anywhere in the approved file."""
    if node is None or isinstance(node, (ast.Constant, ast.Name)):
        return True
    if isinstance(node, ast.Attribute):
        return not node.attr.startswith("_") and _inert(node.value)
    if isinstance(node, ast.Subscript):
        return _inert(node.value) and _inert(node.slice)
    if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
        return all(_inert(element) for element in node.elts)
    if isinstance(node, ast.Dict):
        return None not in node.keys and all(_inert(part) for part in [*node.keys, *node.values])  # no {**x}
    if isinstance(node, ast.UnaryOp):
        return isinstance(node.op, ast.USub) and isinstance(node.operand, ast.Constant)
    return isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr) and _inert(node.left) and _inert(node.right)


def _module_names(tree: ast.Module, *, star: Optional[dict[str, set]] = None) -> Optional[dict[str, set]]:
    """The names a module defines at module level, each with how it is bound (over-approximated: every binding
    outside function and class bodies, plus ``global`` declarations); None for a ``*`` import that is not ``star``.
    Used on the installed harness's own source, which the namespace test checks against the loaded module."""
    names: dict[str, set] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Global):
            for name in node.names:
                _bind(names, name)

    def visit(body: list[ast.stmt]) -> bool:
        for statement in body:
            for node in _module_level_nodes(statement):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    _bind(names, node.name)
                elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
                    _bind(names, node.id)
                elif isinstance(node, (ast.ExceptHandler, ast.MatchAs, ast.MatchStar)) and node.name:
                    _bind(names, node.name)
                elif isinstance(node, ast.MatchMapping) and node.rest:
                    _bind(names, node.rest)
                elif isinstance(node, (ast.Import, ast.ImportFrom)):
                    for alias in node.names:
                        if alias.name != "*":
                            _bind_import(names, node, alias)
                        elif not star:
                            return False
                        else:
                            for name, keys in star.items():
                                names.setdefault(name, set()).update(keys)
        return True

    return names if visit(tree.body) else None


def _module_level_nodes(statement: ast.stmt):
    """``statement`` and the nodes under it that run at module level: everything but the bodies of functions,
    lambdas and classes (their decorators, defaults, annotations and bases run there)."""
    stack: list[ast.AST] = [statement]
    while stack:
        node = stack.pop()
        yield node
        skip = "body" if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)) else None
        for field, value in ast.iter_fields(node):
            if field != skip:
                stack.extend(child for child in (value if isinstance(value, list) else [value])
                             if isinstance(child, ast.AST))
