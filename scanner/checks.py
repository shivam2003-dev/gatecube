"""Checks for mistakes that are common in generated code: swallowed errors, routes without an
authentication check, and tests that cannot fail."""
import ast
import re

AUTH = re.compile(r"auth|login|permission|protect|guard|session|jwt|token|current_user|require|verify|admin|role|security|api_?key|signature|csrf|limiter", re.I)
OPEN_ROUTE = re.compile(r"log-?in|sign-?in|sign-?up|register|webhook|callback|health|forgot|reset|token|oauth|public|metrics", re.I)
WRITES = {"post", "put", "patch", "delete"}
ASSERTS = re.compile(r"\bassert|\bexpect\b|\bshould\b|\.raises\(|\bverify\w*\(|\bfail\(|toMatchSnapshot|\bt\.(is|true|deepEqual|equal|throws|Error|Fatal)|called_with|assertThat|check\(", re.I)
JS_ROUTE = re.compile(r"\b(?:app|router|server|api)\.(post|put|patch|delete)\(\s*(['\"`])([^'\"`]+)\2\s*,\s*(?:[\w.]+\s*\)|(?:async\s*)?(?:function\b|\())")
EMPTY_CATCH = re.compile(r"\bcatch\s*(?:\([^)]*\))?\s*\{\s*\}")
JS_TEST = re.compile(r"\b(?:it|test)(?:\.only)?\(\s*(['\"`])((?:(?!\1).)+)\1\s*,")
TEST_FILE = re.compile(r"(^|/)(tests?|__tests__|spec)/|(^|/)test_[^/]+\.py$|_test\.(py|go|dart|exs|cc|cpp|c)$|\.(test|spec)\.[jt]sx?$|"
                       r"(^|/)[^/]*\.?Tests?/|Tests?\.(cs|java|kt|swift|vb|scala|php)$|(^|/)src/(test|androidTest)/|_spec\.rb$")


def finding(rule, category, severity, file, line, title, description, key):
    return {"rule": rule, "category": category, "severity": severity, "file": file, "line": line, "title": title,
            "description": description, "key": key, "meta": {"confidence": "low" if rule == "route-without-auth" else "high", "effort": 10,
                     **({"aspect": "tests" if rule == "test-without-assertion" else "reliability"} if category == "quality" else {})}}


def swallowed(file, line, key):
    return finding("swallowed-error", "quality", "medium", file, line, "An error is caught and ignored",
                   "Failures here leave no trace. Handle the error, log it, or let it reach the caller.", key)


def no_auth(file, line, route):
    return finding("route-without-auth", "vulnerability", "low", file, line, f"No authentication check is visible on {route}",
                   "This route changes data, and no authentication is visible in the route or its file. If a proxy or a parent "
                   "router checks it, ignore this finding and say where.", route)


def no_assertion(file, line, name):
    return finding("test-without-assertion", "quality", "medium", file, line, f"Test “{name[:80]}” checks nothing",
                   "This test runs code and has no assertion, so it only fails if something crashes. Assert on the result.", name)


def names(node):
    return " ".join(n.id if isinstance(n, ast.Name) else n.attr for n in ast.walk(node) if isinstance(n, (ast.Name, ast.Attribute)))


def python(file, text):
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return
    guarded_file = bool(re.search(r"before_request|dependencies\s*=\s*\[|add_middleware\([^)]*auth", text, re.I))
    for node in ast.walk(tree):
        if isinstance(node, ast.ExceptHandler):
            broad = node.type is None or names(node.type) in ("Exception", "BaseException")
            if broad and all(isinstance(s, ast.Pass) or (isinstance(s, ast.Expr) and isinstance(s.value, ast.Constant)) for s in node.body):
                yield swallowed(file, node.lineno, "except")
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        source = ast.get_source_segment(text, node) or ""
        if node.name.startswith("test") and TEST_FILE.search(file) and not ASSERTS.search(source.partition("\n")[2] or source.partition(":")[2]):
            yield no_assertion(file, node.lineno, node.name)
        if guarded_file or TEST_FILE.search(file):
            continue
        for d in node.decorator_list:
            if not (isinstance(d, ast.Call) and isinstance(d.func, ast.Attribute) and d.args and isinstance(d.args[0], ast.Constant)):
                continue
            verbs = {d.func.attr} if d.func.attr != "route" else {
                e.value.lower() for k in d.keywords if k.arg == "methods" and isinstance(k.value, (ast.List, ast.Tuple))
                for e in k.value.elts if isinstance(e, ast.Constant) and isinstance(e.value, str)}
            others = " ".join(names(o) for o in node.decorator_list if o is not d)
            seen = " ".join([others, names(node.args), *(names(k.value) for k in d.keywords), *(names(s) for s in node.body)])
            route = str(d.args[0].value)
            if verbs & WRITES and not OPEN_ROUTE.search(route) and not AUTH.search(seen):
                yield no_auth(file, node.lineno, f"{sorted(verbs & WRITES)[0].upper()} {route}")


UNIT = re.compile(r"(?:\[(?:Fact|Theory|Test|TestMethod|TestCase)\b[^\]]*\]|@(?:Parameterized)?Test\b(?:\([^)]*\))?)(?:\s*(?:\[[^\]]*\]|@\w+(?:\([^)]*\))?))*\s*"
                  r"(?:(?:public|private|internal|protected|static|async|final|suspend|override|open|fun|void|Task|ValueTask)\s+)*(\w+|`[^`]+`)\s*\([^)]*\)[^{;=]*(\{)")


def closing(text, start):
    """Index after the bracket that closes the one at start. Strings are skipped; good enough for tests."""
    depth, i, quote = 0, start, None
    while i < len(text):
        c = text[i]
        if quote:
            if c == "\\":
                i += 1
            elif c == quote:
                quote = None
        elif c in "'\"`":
            quote = c
        elif c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
            if not depth:
                return i + 1
        i += 1
    return len(text)


def braces(file, text):
    line = lambda pos: text.count("\n", 0, pos) + 1
    for m in EMPTY_CATCH.finditer(text):
        yield swallowed(file, line(m.start()), "catch")
    if re.search(r"\.(cs|java|kt)$", file):
        for m in UNIT.finditer(text):
            head, body = m[0], text[m.start(2):closing(text, m.start(2))]
            if not ASSERTS.search(body) and not re.search(r"ExpectedException|expected\s*=|\bShould|\bThrows", head + body):
                yield no_assertion(file, line(m.start(1)), m[1])
        return
    if not re.search(r"\.([cm]?[jt]sx?|dart)$", file):
        return
    if TEST_FILE.search(file):
        for m in JS_TEST.finditer(text):
            body = text[m.end():closing(text, text.index("(", m.start()))]
            if not ASSERTS.search(body):
                yield no_assertion(file, line(m.start()), m[2])
    elif not re.search(r"\.use\([^)]*" + AUTH.pattern, text, re.I):
        for m in JS_ROUTE.finditer(text):
            handler = text[m.start():closing(text, text.index("(", m.start()))]
            if not OPEN_ROUTE.search(m[3]) and not AUTH.search(handler):
                yield no_auth(file, line(m.start()), f"{m[1].upper()} {m[3]}")


def run(files):
    out = []
    for file, text in files.items():
        out += python(file, text) if file.endswith(".py") else braces(file, text)
    return out[:2000]
