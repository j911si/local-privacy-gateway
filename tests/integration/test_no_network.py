from __future__ import annotations

import ast
import builtins
from pathlib import Path

import pytest

from privacy_gateway import windows_acl

PACKAGE_ROOT = Path(__file__).resolve().parents[2] / "privacy_gateway"
FORBIDDEN = frozenset(
    {
        "socket",
        "socketserver",
        "selectors",
        "http",
        "urllib.request",
        "urllib3",
        "requests",
        "httpx",
        "aiohttp",
        "ssl",
        "ftplib",
        "smtplib",
        "imaplib",
        "poplib",
        "telnetlib",
        "xmlrpc",
        "webbrowser",
        "subprocess",
        "ctypes",
        "_ctypes",
        "_socket",
        "asyncio",
        "privacy_gateway_proxy",
    }
)
FORBIDDEN_CALLS = frozenset(
    {
        "__import__",
        "eval",
        "exec",
        "import_module",
        "importlib.import_module",
        "os.system",
        "os.popen",
    }
)


def imported_modules(source: str) -> set[str]:
    names: set[str] = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            names.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            names.add(node.module)
            names.update(f"{node.module}.{alias.name}" for alias in node.names)
    return names


def dotted_name(func: ast.expr) -> str:
    """The dotted name of a call target, or an empty string for anything else."""
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        prefix = dotted_name(func.value)
        return f"{prefix}.{func.attr}" if prefix else func.attr
    return ""


def called_names(source: str) -> set[str]:
    return {
        dotted_name(node.func) for node in ast.walk(ast.parse(source)) if isinstance(node, ast.Call)
    }


def offending(source: str) -> set[str]:
    """Forbidden imports and forbidden dynamic-import or process calls in one source file."""
    imports = {
        name
        for name in imported_modules(source)
        for forbidden in FORBIDDEN
        if name == forbidden or name.startswith(f"{forbidden}.")
    }
    calls = {
        name
        for name in called_names(source)
        if name in FORBIDDEN_CALLS or name.startswith("os.exec")
    }
    return imports | calls


# ctypes is the only way to read a Windows DACL without a new dependency. windows_acl.py alone may
# use it, and everything it touches is listed here: a new name, function or DLL fails the test.
CTYPES_MODULE = PACKAGE_ROOT / "windows_acl.py"
CTYPES_DLLS = frozenset({"advapi32", "kernel32"})
CTYPES_IMPORTS = {
    "import ctypes", "import errno", "import os", "import re", "import msvcrt",
    "import tempfile",
    "from pathlib import Path", "from __future__ import annotations",
}
CTYPES_ATTRIBUTES = frozenset(
    {
        "ctypes.WinDLL", "ctypes.byref", "ctypes.c_ulong", "ctypes.c_void_p",
        "ctypes.c_void_p.from_buffer", "ctypes.create_string_buffer", "ctypes.create_unicode_buffer", "ctypes.get_last_error",
        "ctypes.wstring_at", "msvcrt.get_osfhandle",
        "advapi32.ConvertSecurityDescriptorToStringSecurityDescriptorW",
        "advapi32.ConvertSidToStringSidW", "advapi32.GetSecurityInfo",
        "advapi32.GetTokenInformation", "advapi32.OpenProcessToken",
        "kernel32.CloseHandle", "kernel32.LocalFree", "kernel32.GetFinalPathNameByHandleW",
        "kernel32.GetDriveTypeW", "buffer.value",
        "errno.EACCES", "os.name", "os.path", "os.path.islink", "re.compile",
        "tempfile.NamedTemporaryFile", "probe.fileno", "probe.name", "handle.fileno",
        "folder.mkdir", "os.path.lexists", "log.open",
        "_ALLOWED.findall", "_LOCAL_PATH.fullmatch", "local.group", "_SDDL.fullmatch", "match.group", "user.endswith",
    }
)  # fmt: skip
CTYPES_BUILTINS = frozenset(
    {"OSError", "PermissionError", "bool", "frozenset", "int", "set", "str"}
)


def ctypes_use_is_bounded(source: str) -> bool:
    """True when the source uses only the imports, names, functions and DLLs listed above."""
    tree = ast.parse(source)
    nodes = list(ast.walk(tree))
    dll_calls = {
        id(node.func)
        for node in nodes
        if isinstance(node, ast.Call)
        and dotted_name(node.func) == "ctypes.WinDLL"
        and len(node.args) == 1
        and isinstance(node.args[0], ast.Constant)
        and node.args[0].value in CTYPES_DLLS
        and all(keyword.arg == "use_last_error" for keyword in node.keywords)
    }
    attribute_bases = {id(node.value) for node in nodes if isinstance(node, ast.Attribute)}
    for node in nodes:
        if isinstance(node, (ast.Import, ast.ImportFrom)) and ast.unparse(node) not in CTYPES_IMPORTS:
            return False
        if isinstance(node, ast.Subscript):
            return False
        if isinstance(node, ast.Attribute):
            if ast.unparse(node) not in CTYPES_ATTRIBUTES:
                return False
            if node.attr == "WinDLL" and id(node) not in dll_calls:
                return False
        if isinstance(node, ast.Name):
            if node.id in {"ctypes", "msvcrt"} and id(node) not in attribute_bases:
                return False
            if node.id.startswith("__") or (
                hasattr(builtins, node.id) and node.id not in CTYPES_BUILTINS
            ):
                return False
    return True


def borrows_ctypes(source: str) -> bool:
    """True when a module reaches ctypes through windows_acl instead of importing it."""
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Attribute) and node.attr in {"ctypes", "msvcrt", "windows_acl"}:
            return True
        if isinstance(node, ast.Import) and any("windows_acl" in a.name for a in node.names):
            return True
        if isinstance(node, ast.ImportFrom):
            names = {alias.name for alias in node.names}
            if names & {"ctypes", "msvcrt", "windows_acl"}:
                return True
            if (node.module or "").endswith("windows_acl") and not names <= {"refuse_if_open", "refuse_open_folder"}:
                return True
    return False


@pytest.mark.parametrize("path", sorted(PACKAGE_ROOT.rglob("*.py")), ids=str)
def test_module_never_imports_the_network(path: Path) -> None:
    source = path.read_text(encoding="utf-8")
    assert not borrows_ctypes(source)
    if path == CTYPES_MODULE:
        assert offending(source) == {"ctypes"}
        assert ctypes_use_is_bounded(source)
        return
    assert offending(source) == set()


def test_ctypes_is_no_global_of_the_acl_reader() -> None:
    """Else `refuse_if_open.__globals__` hands it to every module that imports the function."""
    assert not {"ctypes", "msvcrt"} & set(vars(windows_acl))


@pytest.mark.parametrize(
    "addition",
    [
        'ctypes.WinDLL("ws2_32")',
        "ctypes.WinDLL(name)",
        'ctypes.WinDLL("kernel32", handle=1)',
        'ctypes.WinDLL("kernel32", 0, 1)',
        'ctypes.CDLL("libc.so.6")',
        "ctypes.windll.ws2_32",
        "ctypes.pythonapi.PyRun_SimpleString",
        "ctypes.CFUNCTYPE(None)(1234)()",
        'load = ctypes.WinDLL\nload("ws2_32")',
        'c = ctypes\nc.WinDLL("ws2_32")',
        'import ctypes as c\nc.WinDLL("ws2_32")',
        'from ctypes import WinDLL\nWinDLL("ws2_32")',
        "import ctypes.util",
        "import socket",
        'getattr(ctypes, "CDLL")',
        'vars(ctypes)["CDLL"]',
        'ctypes.__dict__["CDLL"]',
        '__builtins__["__import__"]("socket")',
        'kernel32 = ctypes.WinDLL("kernel32")\nkernel32.LoadLibraryW("ws2_32")',
        'kernel32 = ctypes.WinDLL("kernel32")\nkernel32["LoadLibraryW"]("ws2_32")',
        'ctypes.WinDLL("kernel32").GetProcAddress(1, b"connect")',
        "import msvcrt\nx = msvcrt",
        'os.system("ls")',
    ],
)
def test_the_ctypes_exception_stays_bounded(addition: str) -> None:
    source = CTYPES_MODULE.read_text(encoding="utf-8")
    assert ctypes_use_is_bounded(source)
    assert not ctypes_use_is_bounded(f"{source}\n{addition}\n")


@pytest.mark.parametrize(
    "source",
    [
        "from .windows_acl import ctypes",
        "from privacy_gateway.windows_acl import ctypes as c",
        "from .windows_acl import *",
        "from .windows_acl import _file_sddl",
        "from . import windows_acl",
        "import privacy_gateway.windows_acl as w",
        "import privacy_gateway\nprivacy_gateway.windows_acl",
        "from .vault import x\nx.ctypes",
    ],
)
def test_no_other_module_borrows_ctypes(source: str) -> None:
    assert borrows_ctypes(source)


@pytest.mark.parametrize(
    "source",
    [
        "import socket",
        "import subprocess",
        "import asyncio",
        "import ctypes",
        "import xmlrpc.client",
        "import privacy_gateway_proxy.streaming",
        "from privacy_gateway_proxy import server",
        'importlib.import_module("socket")',
        'import_module("socket")',
        '__import__("socket")',
        'os.system("ls")',
        'os.popen("ls")',
        'os.execv("/bin/ls", [])',
        'eval("1 + 1")',
        'exec("x = 1")',
    ],
)
def test_the_checker_catches_known_evasions(source: str) -> None:
    assert offending(source)


def test_the_checker_accepts_a_harmless_module() -> None:
    source = "import json\nfrom pathlib import Path\n\njson.dumps(str(Path.cwd()))\n"
    assert offending(source) == set()
