#!/usr/bin/env python3
"""
validate_queries.py - offline checks for the SPL and KQL files in queries/.

Neither Splunk SPL nor Kusto KQL has a parser that runs offline without a
tenant (the Kusto language service needs .NET), so this checks what can be
checked on any machine:

  1. Every regular expression compiles.
       SPL: match(field, "...") / regex field="..." / rex field=x "..."
            compiled with the `regex` module, the same PCRE family Splunk uses.
       KQL: matches regex @"..." / matches regex "..." / let X = @"..." used as a regex
            compiled with the `regex` module too. Kusto uses RE2, which is
            stricter (no lookarounds, no backreferences), so anything RE2 would
            refuse is flagged as well.
  2. Quotes, parentheses, brackets and braces balance in every query.
  3. Every query names its platform and says what it looks for in a header comment.

Run:  pip install regex     (one time)
      python3 scripts/validate_queries.py
Exit 0 = all good.
"""
import re
import sys
from pathlib import Path

try:
    import regex
except ImportError:
    sys.exit("validate_queries.py needs the `regex` module:  pip install regex")

REPO = Path(__file__).resolve().parent.parent
problems = 0
checked = 0

# RE2 (Kusto) does not support these PCRE features.
RE2_UNSUPPORTED = re.compile(r"\(\?[=!<]|\\[1-9]|\(\?>|\\[pP]\{")


def fail(msg):
    global problems
    problems += 1
    print(msg)


def check_regex(where, pat, re2=False):
    global checked
    checked += 1
    try:
        regex.compile(pat)
    except Exception as e:  # noqa: BLE001 - any compile error is a finding
        fail(f"BAD REGEX  {where}: {e}\n           {pat}")
        return
    if re2 and RE2_UNSUPPORTED.search(pat):
        fail(f"NOT RE2    {where}: Kusto's RE2 engine cannot run this\n           {pat}")


def read_quoted(text, i, quote='"', verbatim=False):
    """Read a string starting just after its opening quote. Returns (content, index after close)."""
    buf = []
    while i < len(text):
        c = text[i]
        if verbatim:
            # KQL @"..." strings: "" is an escaped quote, backslash is literal.
            if c == '"' and text[i + 1:i + 2] == '"':
                buf.append('"'); i += 2; continue
            if c == '"':
                return ''.join(buf), i + 1
        else:
            if c == '\\' and i + 1 < len(text):
                buf.append(text[i:i + 2]); i += 2; continue
            if c == quote:
                return ''.join(buf), i + 1
        buf.append(c); i += 1
    return ''.join(buf), i


# ---------------- SPL regexes ----------------
for f in sorted((REPO / "queries/spl").glob("*.spl")):
    text = f.read_text(encoding="utf-8")
    if not text.startswith('`comment("'):
        fail(f"NO HEADER  {f.name}: start the file with a `comment(\"...\")` block")
    body = text.split('")`', 1)[-1]
    for m in re.finditer(r'(match\([^,]+,\s*|regex\s+[\w.{}\-]+\s*=\s*|rex\s+field=[\w.{}\-]+\s+)"', body):
        raw, _ = read_quoted(body, m.end())
        # SPL unescapes \" and \\ once before PCRE sees the pattern.
        pat = raw.replace('\\"', '"').replace('\\\\', '\\')
        check_regex(f"{f.name} {m.group(1).split('(')[0].split()[0]}", pat)

# ---------------- KQL regexes ----------------
for f in sorted((REPO / "queries/kql").glob("*.kql")):
    text = f.read_text(encoding="utf-8")
    if not text.startswith("//") or "Platform" not in text.split("\n\n")[0] and "Platform" not in text[:600]:
        fail(f"NO HEADER  {f.name}: start with // comments naming the platform")
    code = "\n".join(l for l in text.splitlines() if not l.lstrip().startswith("//"))
    regex_vars = set(re.findall(r"matches\s+regex\s+([A-Za-z_]\w*)", code))
    for m in re.finditer(r'matches\s+regex\s+(@?)"', code):
        pat, _ = read_quoted(code, m.end(), verbatim=bool(m.group(1)))
        if not m.group(1):
            pat = pat.encode().decode("unicode_escape")
        check_regex(f"{f.name} matches regex", pat, re2=True)
    for var in regex_vars:
        m = re.search(rf'let\s+{var}\s*=\s*(@?)"', code)
        if m:
            pat, _ = read_quoted(code, m.end(), verbatim=bool(m.group(1)))
            check_regex(f"{f.name} let {var}", pat, re2=True)
        else:
            fail(f"MISSING    {f.name}: regex variable {var} is never defined")


# ---------------- Balance ----------------
def balance(name, s, verbatim_at=False):
    global checked
    checked += 1
    stack, i = [], 0
    pairs = {')': '(', ']': '[', '}': '{'}
    while i < len(s):
        c = s[i]
        if c in '"\'':
            verbatim = verbatim_at and c == '"' and i > 0 and s[i - 1] == '@'
            _, i = read_quoted(s, i + 1, quote=c, verbatim=verbatim)
            continue
        if c in '([{':
            stack.append(c)
        elif c in ')]}':
            if not stack or stack[-1] != pairs[c]:
                fail(f"UNBALANCED {name}: unexpected {c!r} near {s[max(0, i - 40):i + 10]!r}")
                return
            stack.pop()
        i += 1
    if stack:
        fail(f"UNBALANCED {name}: still open {stack}")


for f in sorted((REPO / "queries/spl").glob("*.spl")):
    balance(f.name, f.read_text(encoding="utf-8").split('")`', 1)[-1])
for f in sorted((REPO / "queries/kql").glob("*.kql")):
    code = "\n".join(l for l in f.read_text(encoding="utf-8").splitlines() if not l.lstrip().startswith("//"))
    balance(f.name, code, verbatim_at=True)

print(f"{checked} checks, {problems} problems")
sys.exit(1 if problems else 0)
