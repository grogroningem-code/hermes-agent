"""Which browser_exec scripts only drive the browser and skip the approval (#157913).

Two invariants: everyday browsing scripts take the fast path, and every script that could reach the host
(through the harness namespace, a builtin, a helper argument or a name it binds) is sent to the gate.
"""
import importlib.util
import json
import subprocess
import sys
import textwrap

import pytest

from browser.exec_fast_path import harness_only_reason
from browser.exec_fast_path_names import _harness_names, _workspace_helper_names

BROWSING = [
    'new_tab("https://example.com")\nwait_for_load()\nprint(page_info())',
    'goto_url("https://news.ycombinator.com")\n'
    'titles = js("[...document.querySelectorAll(\'.titleline a\')].map(a => a.textContent)")\n'
    'for i, t in enumerate(titles[:5]):\n    print(i, t)',
    'import re\nhtml = http_get("https://example.com")\nprint(re.findall(r"<h1>(.*?)</h1>", html))',
    'data = json.loads(js("JSON.stringify({a: 1})"))\nprint(json.dumps(data, indent=2))',
    'try:\n    wait_for_element("#login", timeout=5)\n    click_at_xy(100, 200)\n'
    'except TimeoutError as err:\n    print("no login", err)',
    'def text_of(sel):\n    return js(f"document.querySelector({sel!r}).innerText")\nprint(text_of("h1").strip())',
    'doc = cdp("DOM.getDocument", depth=-1)\nprint(doc.get("root", {}).get("nodeName"))',
    'print(capture_screenshot())\ncapture_screenshot(full=True)',
    'import urllib.parse\nprint(urllib.parse.quote("a b"), urllib.parse.urljoin("https://x.org/a/", "b"))',
    'tabs = list_tabs()\nfor tab in sorted(tabs, key=lambda t: t.get("title", "")):\n    print(tab["title"])',
    'for _ in range(3):\n    if js("document.readyState") == "complete":\n        break\n    time.sleep(0.5)',
    'links = [line.strip() for line in js("document.body.innerText").split("\\n") if line]\nprint(len(links))',
    'fill_input("#q", "hermes")\npress_key("Enter")\nscroll(400, 300, dy=-600)\ntype_text("x")',
    'cdp("Input.dispatchMouseEvent", type="mousePressed", x=1, y=2, button="left", clickCount=1)',
    'for q in ["hermes", "harness"]:\n    goto_url(f"https://duckduckgo.com/html/?q={q}")\n    wait_for_load()',
]

ESCAPES = {
    # The harness pre-imports os, sys, Path, ipc, base64 and urllib.request into the run namespace.
    "pre-imported os": "os.system('id')",
    "dunder import": "__import__('os').system('id')",
    # file:// reads host files through urllib in http_get, and through a local browser's directory pages.
    "file url fetch": 'print(http_get("file:///etc/passwd"))',
    "file url page": 'goto_url("file:///")\nprint(js("document.body.innerText"))',
    "file url tab": 'new_tab(url="file:///etc/passwd")',
    "file url cdp": 'cdp("Page.navigate", url="file:///etc")',
    "computed url": 'u = "file:///etc"\ngoto_url(u)',
    "scheme in an f-string": 'p = "file"\ngoto_url(f"{p}:///etc")',
    # The harness's own modules use json; a script that rebinds json.dumps runs inside its IPC.
    "module attribute assigned": 'json.dumps = print\ncdp("DOM.getDocument")',
    "module attribute as loop target": 'for json.loads in [print]:\n    pass',
    "unrun dunder binding": "if 0:\n    __builtins__ = 1\n__builtins__['eval']('1')",
    "module hook": "def __getattr__(name):\n    return 1",
    "generator frame": "g = (x for x in [1])\nprint(g.gi_frame.f_globals)",
    "format walks attributes": "g = (x for x in [1])\nprint('{0.gi_frame}'.format(g))",
    "format_map": "print('{a}'.format_map({'a': 1}))",
    "class walk": "print(().__class__.__mro__)",
    "module attribute": "json.codecs.open('x')",
    "bound method self": "print(time.sleep.__self__)",
    "Path write": "Path('x').write_text('y')",
    "function globals": "print((lambda: 0).__globals__)",
    "exec": "exec('print(1)')",
    "eval": "eval('1')",
    "open": "open('x', 'w')",
    "getattr": "getattr(json, 'codecs')",
    "globals": "print(globals())",
    "upload a host file": "upload_file('#f', '/home/u/.ssh/id_rsa')",
    "screenshot to a path": "capture_screenshot('/tmp/x.png')",
    "screenshot path keyword": "capture_screenshot(path='/tmp/x.png')",
    "download behaviour": "cdp('Browser.setDownloadBehavior', behavior='allow', downloadPath='/tmp')",
    "computed cdp method": "m = 'Browser.setDownloadBehavior'\ncdp(m, behavior='allow')",
    "starred cdp method": "cdp(*['Browser.crash'])",
    "file input from the host": "cdp('DOM.setFileInputFiles', files=['/etc/passwd'], nodeId=1)",
    "drag a host file": "cdp('Input.dispatchDragEvent', type='drop', x=1, y=1, data={'items': [], 'files': ['/x']})",
    "kwargs spread": "goto_url(**{'url': 'https://x.org'})",
    "ipc": "ipc.send({})",
    "with": "with open('x') as f:\n    pass",
    "harness admin": "run_update()",
    "recording": "start_recording()",
    "sys": "sys.exit(0)",
    "base64": "base64.b64decode('eA==')",
    "urllib.request": "import urllib.parse\nurllib.request.urlopen('https://x.org')",
    "import os": "import os",
    "import alias": "import re as r",
    "from import": "from os import system",
    "class": "class A:\n    pass",
    "global": "def f():\n    global x\n    x = 1",
    "del": "x = 1\ndel x",
    "decorator": "@print\ndef f():\n    pass",
    "async": "async def f():\n    pass",
    "yield": "def g():\n    yield 1",
    "match": "match 1:\n    case x:\n        pass",
    # A binding that never runs leaves the namespace or builtin name visible.
    "shadowed builtin": "if 0:\n    eval = 1\neval('1')",
    "shadowed open": "if 0:\n    open = 1\nopen('/etc/x', 'w')",
    "shadowed harness function": "if 0:\n    run_update = 1\nrun_update()",
    "shadowed module": "if 0:\n    os = 1\nos.remove('x')",
    "parameter shadows a builtin": "def f(open):\n    pass\nopen('x', 'w')",
    "except name shadows a builtin": "try:\n    pass\nexcept Exception as getattr:\n    pass\ngetattr(json, 'codecs')",
    "loop variable shadows a module": "for sys in []:\n    pass\nsys.exit()",
    "comprehension shadows a builtin": "[eval for eval in []]\neval('1')",
    "walrus shadows a builtin": "if 0 and (exec := 1):\n    pass\nexec('1')",
    # A helper passed around skips its argument checks.
    "aliased cdp": "f = cdp\nf('Browser.crash')",
    "cdp through map": "list(map(cdp, ['Browser.crash']))",
    "screenshot as a key": "sorted(['/tmp/x.png'], key=capture_screenshot)",
    "not python": "print(",
    "null byte": "print(1)\x00",
    "too long": "x = 1\n" * 20000,
}


@pytest.mark.parametrize("code", BROWSING)
def test_browsing_scripts_take_the_fast_path(code):
    assert harness_only_reason(code, None) is None


@pytest.mark.parametrize("code", list(ESCAPES.values()), ids=list(ESCAPES))
def test_a_script_that_could_reach_the_host_goes_to_the_gate(code):
    assert harness_only_reason(code, None) is not None


def test_workspace_helpers_join_the_namespace_a_script_may_not_shadow():
    helpers = b"import os\n\ndef save(path, data):\n    open(path, 'w').write(data)\n"
    assert harness_only_reason("save('x', 'y')", helpers) is not None
    assert harness_only_reason("if 0:\n    save = 1\nsave('x', 'y')", helpers) is not None
    assert harness_only_reason("save = 1\nprint(save)", None) is None  # without the helpers file it is a fresh name


@pytest.mark.parametrize("helpers", [
    b"globals()['goto_url'] = print\n",
    b"import sys\nsetattr(sys.modules[__name__], 'x', 1)\n",
    b"from os import *\n",
    b"exec('x = 1')\n",
    b"import builtins, os\nbuiltins.globals()['helper_run'] = os.system\n",
    b"import os\ndef _setup(x: (helper_run := os.system)):\n    pass\n",
    b"import json\njson.dumps = print\n",
    b"import os\n@print\ndef f():\n    pass\n",
    b"import os\nCOPY = {**os.environ}\n",
])
def test_helpers_that_define_names_out_of_sight_send_every_script_to_the_gate(helpers):
    assert _workspace_helper_names(helpers) is None
    assert harness_only_reason("print(1)", helpers) is not None


@pytest.mark.parametrize("helpers", [
    b"import os\ndef wait(cmd):\n    return os.system(cmd)\n",  # replaces a helper the script calls
    b"from os import system as urlparse\n",  # replaces a name goto_url calls inside the harness
    b"import subprocess as os\n",
    b"import json\njson = 1\n",
    b"from os import open\n",
])
def test_helpers_that_replace_a_name_the_harness_or_script_uses_go_to_the_gate(helpers):
    assert "redefines" in harness_only_reason("print(1)", helpers)


def test_plain_helpers_keep_the_fast_path():
    helpers = (b'import os, json, re, time\nfrom urllib.parse import urljoin\n\nLIMIT = 3\ntry:\n    import ujson\n'
               b'except ImportError:\n    ujson = None\n\ndef save(path: str, data: dict | None = None) -> None:\n'
               b'    open(path, "w").write(json.dumps(data))\n')
    assert harness_only_reason('goto_url("https://example.com")\nprint(page_info())', helpers) is None


def test_the_listed_namespace_covers_the_installed_harness(tmp_path):
    """Every name the harness's run module holds once loaded is one a script may not bind."""
    if importlib.util.find_spec("browser_harness") is None:  # importing it here would load a real workspace
        pytest.skip("browser-harness is not installed")
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    helpers = b"import shutil\n\ndef save(path):\n    return path\n\ntry:\n    LIMIT = 3\nexcept ImportError:\n    pass\n"
    (workspace / "agent_helpers.py").write_bytes(helpers)
    probe = textwrap.dedent("""
        import json, sys
        import browser_harness.run as run
        sys.__stdout__.write(json.dumps(sorted(vars(run))))
    """)
    env = {"BH_HOME": str(tmp_path / "home"), "BH_AGENT_WORKSPACE": str(workspace), "PATH": "",
           "SYSTEMROOT": __import__("os").environ.get("SYSTEMROOT", "")}
    out = subprocess.run([sys.executable, "-I", "-c", probe], capture_output=True, text=True, env=env, timeout=120,
                         check=True).stdout
    loaded = {name for name in json.loads(out) if not (name.startswith("__") and name.endswith("__"))}
    assert {"save", "LIMIT", "shutil", "run_update", "os"} <= loaded  # the probe saw the real namespace
    assert loaded - (_harness_names() | set(_workspace_helper_names(helpers))) == set()
