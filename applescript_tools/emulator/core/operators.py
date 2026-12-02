"""AppleScript's operators and value conversions: arithmetic (with its
30-bit integers that turn into reals), comparison and containment (case
insensitive unless `considering case`), concatenation, coercion (`as text`,
`as number`, …), and elements of text and lists (characters, words,
paragraphs, text items, ranges). Mixed into the Emulator."""

from __future__ import annotations

import datetime as _dt
import math
import re

from applescript_tools import ast as A
from applescript_tools.ast import BinaryOpKind as B
from applescript_tools.emulator.core import values as V
from applescript_tools.emulator.core.render import format_date, term_name

TEXT_CLASSES = {"ctxt", "TEXT", "utxt", "utf8", "STXT", "cstr", "itxt", "sutx", "psxp"}
_TEXT_CLASS_NAMES = {"ctxt", "TEXT", "utxt"}  # text, string, Unicode text
FILE_CLASSES = {"file", "alis", "furl", "psxf", "fss "}
MAX_INT = 536870911  # AppleScript integers are 30-bit; larger results become reals

_OPS = {B.ADD: "+", B.SUB: "-", B.MUL: "*", B.DIV: "/", B.QUOTIENT: "div", B.MOD: "mod", B.POW: "^",
        B.LT: "<", B.LE: "≤", B.GT: ">", B.GE: "≥"}

MONTHS = ["jan ", "feb ", "mar ", "apr ", "may ", "jun ", "jul ", "aug ", "sep ", "oct ", "nov ", "dec "]
WEEKDAYS = ["mon ", "tue ", "wed ", "thu ", "fri ", "sat ", "sun "]


class Operators:
    """Mixed into Emulator."""

    def operate(self, op, a, b):
        if op is B.CONCAT:
            return self.concat(a, b)
        if op is B.EQ:
            return self.equal(a, b)
        if op is B.NE:
            r = self.equal(a, b)
            return r if V.is_unknown(r) else not r
        if op in (B.LT, B.LE, B.GT, B.GE):
            return self.compare(op, a, b)
        if op is B.CONTAINS:
            return self.contains(a, b)
        if op is B.STARTS_WITH or op is B.ENDS_WITH:
            return self.starts_ends(op, a, b)
        return self.arith(op, a, b)

    def arith(self, op, a, b):
        if V.is_unknown(a) or V.is_unknown(b):
            return V.Unknown(f"{self.render(a)} {_OPS.get(op, op.name)} {self.render(b)}")
        if isinstance(a, V.ASDate) and op in (B.ADD, B.SUB):
            if isinstance(b, V.ASDate) and op is B.SUB:
                return int((a.value - b.value).total_seconds())
            delta = _dt.timedelta(seconds=float(self.as_number(b)))
            return V.ASDate(a.value + delta if op is B.ADD else a.value - delta)
        x, y = self.as_number(a), self.as_number(b)
        if V.is_unknown(x) or V.is_unknown(y):
            return V.Unknown(f"{self.render(a)} {_OPS.get(op, op.name)} {self.render(b)}")
        try:
            if op is B.ADD:
                r = x + y
            elif op is B.SUB:
                r = x - y
            elif op is B.MUL:
                r = x * y
            elif op is B.DIV:
                r = float(x) / y
            elif op is B.QUOTIENT:
                q = abs(x) // abs(y)
                r = int(q if (x >= 0) == (y >= 0) else -q)
            elif op is B.MOD:
                r = math.fmod(x, y)
                if isinstance(x, int) and isinstance(y, int):
                    r = int(r)
            elif op is B.POW:
                r = float(x) ** y
            else:
                return V.Unknown(op.name)
        except ZeroDivisionError:
            raise V.ASError("Can’t divide by zero.", -2701)
        if isinstance(r, int) and _overflows(op, x, y, r):
            r = float(r)
        return r

    def concat(self, a, b):
        if isinstance(a, (str, V.SymText)) or (V.is_unknown(a) and not isinstance(b, (list, V.Record))):
            return V.sym_concat(self.as_text(a), self.as_text(b))
        if isinstance(a, list):
            return a + (b if isinstance(b, list) else [b])
        if isinstance(a, V.Record) and isinstance(b, V.Record):
            merged = dict(b.fields)
            merged.update(a.fields)
            return V.Record(merged)
        if isinstance(b, list):
            return [a] + b
        return [a, b]

    def fold(self, s: str) -> str:
        return s if self.considering_case else s.casefold()

    def equal(self, a, b):
        if (a is V.MISSING and getattr(b, "present", False)) or (b is V.MISSING and getattr(a, "present", False)):
            return False  # e.g. an unanswered download: content arrived, we just don't know it
        if V.is_unknown(a) or V.is_unknown(b):
            return V.Unknown(f"{self.render(a)} = {self.render(b)}")
        if isinstance(a, str) and isinstance(b, str):
            return self.fold(a) == self.fold(b)
        if isinstance(a, bool) or isinstance(b, bool):
            return type(a) is type(b) and a == b
        if isinstance(a, (int, float)) and isinstance(b, (int, float)):
            return a == b
        if isinstance(a, list) and isinstance(b, list):
            if len(a) != len(b):
                return False
            for x, y in zip(a, b):
                r = self.equal(x, y)
                if r is not True:
                    return r
            return True
        if isinstance(a, V.Record) and isinstance(b, V.Record):
            return a.fields.keys() == b.fields.keys() and all(self.equal(a.fields[k], b.fields[k]) is True for k in a.fields)
        if isinstance(a, V.ASDate) and isinstance(b, V.ASDate):
            return a.value == b.value
        if type(a) is not type(b):
            return False
        if isinstance(a, V.Constant) and {a.code, b.code} <= _TEXT_CLASS_NAMES:
            return True  # `class of "x" is string`: string, text and Unicode text are one class
        return a == b or a is b

    def compare(self, op, a, b):
        if V.is_unknown(a) or V.is_unknown(b):
            return V.Unknown(f"{self.render(a)} {_OPS[op]} {self.render(b)}")
        if isinstance(a, str):
            x, y = self.fold(a), self.as_text(b)
            if V.is_unknown(y):
                return V.Unknown(f"{self.render(a)} {_OPS[op]} {self.render(b)}")
            y = self.fold(y)
        elif isinstance(a, V.ASDate) and isinstance(b, V.ASDate):
            x, y = a.value, b.value
        else:
            x, y = self.as_number(a), self.as_number(b)
            if V.is_unknown(x) or V.is_unknown(y):
                return V.Unknown(f"{self.render(a)} {_OPS[op]} {self.render(b)}")
        return {B.LT: x < y, B.LE: x <= y, B.GT: x > y, B.GE: x >= y}[op]

    def contains(self, a, b):
        if V.is_unknown(a) or V.is_unknown(b):
            return V.Unknown(f"{self.render(a)} contains {self.render(b)}")
        if isinstance(a, str):
            t = self.as_text(b)
            return V.Unknown("contains") if V.is_unknown(t) else self.fold(t) in self.fold(a)
        if isinstance(a, list):
            if isinstance(b, list):
                n = len(b)
                return n == 0 or any(all(self.equal(a[i + j], b[j]) is True for j in range(n)) for i in range(len(a) - n + 1))
            return any(self.equal(x, b) is True for x in a)
        if isinstance(a, V.Record) and isinstance(b, V.Record):
            return all(k in a.fields and self.equal(a.fields[k], v) is True for k, v in b.fields.items())
        return self.equal(a, b)

    def starts_ends(self, op, a, b):
        if V.is_unknown(a) or V.is_unknown(b):
            return V.Unknown("starts/ends with")
        if isinstance(a, list):
            if not a:
                return False
            return self.equal(a[0] if op is B.STARTS_WITH else a[-1], b) is True
        x, y = self.fold(self.as_text(a)), self.fold(self.as_text(b))
        return x.startswith(y) if op is B.STARTS_WITH else x.endswith(y)

    def elements(self, c, cls: str):
        if V.is_unknown(c):
            return V.Unknown(f"every {term_name(cls)} of {self.render(c)}")
        if isinstance(c, str):
            if cls in ("cha ", "cobj"):  # the items of a text are its characters
                return list(c)
            if cls == "cwor":
                # `3.14`, `x.org`, `3,000`, `don't` are one word; `e-mail`, `a/b` are two
                return re.findall(r"[\w'’]+(?:[.,][\w'’]+)*", c)
            if cls == "cpar":
                if c == "":
                    return []
                return re.split("\r\n|\r|\n|\u2028|\u2029", c)
            if cls == "citm":
                return self.text_items(c)
            if cls in ("ctxt", "TEXT"):
                return [c]
        if isinstance(c, list):
            if cls == "cobj":
                return list(c)
            wanted = {"TEXT": (str,), "ctxt": (str,), "utxt": (str,), "long": (int,), "doub": (float,),
                      "nmbr": (int, float), "list": (list,), "reco": (V.Record,), "bool": (bool,)}.get(cls)
            if wanted:
                return [x for x in c if isinstance(x, wanted) and not (isinstance(x, bool) and bool not in wanted)]
        if isinstance(c, V.Record) and cls == "cobj":
            return list(c.fields.values())
        raise V.ASError(f"Can’t get every {term_name(cls)} of {self.render(c)}.", -1728, gap=True)

    def text_items(self, s: str):
        delims = self.tid if isinstance(self.tid, list) else [self.tid]
        delims = [d for d in (self.as_text(x) for x in delims) if isinstance(d, str)]
        if s == "":
            return []
        if not delims or all(d == "" for d in delims):
            return list(s)
        delims = sorted((d for d in delims if d), key=len, reverse=True)
        flags = 0 if self.considering_case else re.IGNORECASE
        return re.split("|".join(re.escape(d) for d in delims), s, flags=flags)

    def _index(self, i: int, n: int) -> int:
        if i == 0 or abs(i) > n:
            raise V.ASError(f"Can’t get item {i}: index out of range.", -1728)
        return i - 1 if i > 0 else n + i

    def element(self, c, cls: str, key):
        if V.is_unknown(c) or V.is_unknown(key):
            return V.Unknown(f"{term_name(cls)} {self.render(key)} of {self.render(c)}")
        if isinstance(c, str) and cls in ("ctxt", "TEXT"):
            cls = "cha "
        if isinstance(c, V.Record) and isinstance(key, str):
            return c.fields.get(self._record_key(c, key), V.MISSING)
        if not isinstance(key, int) or isinstance(key, bool):
            n = self.as_number(key)
            if isinstance(n, float) and math.isfinite(n):
                n = _index_number(n)
            if not isinstance(n, int):
                raise V.ASError(f"Can’t get {term_name(cls)} {self.render(key)}.", -1728, gap=True)
            key = n
        items = self.elements(c, cls)
        return items[self._index(key, len(items))]

    def element_range(self, c, cls: str, a, b):
        if V.is_unknown(c) or V.is_unknown(a) or V.is_unknown(b):
            return V.Unknown(f"{term_name(cls)} {self.render(a)} thru {self.render(b)} of {self.render(c)}")
        a, b = self.as_number(a), self.as_number(b)
        as_text = isinstance(c, str) and cls in ("ctxt", "TEXT")
        items = self.elements(c, "cha " if as_text else cls)
        n = len(items)
        i, j = self._index(_index_number(a), n), self._index(_index_number(b), n)
        if i > j:
            i, j = j, i
        part = items[i:j + 1]
        return "".join(part) if as_text else part

    def _chars_by_id(self, v):
        if V.is_unknown(v):
            return V.Unknown(f"character id {self.render(v)}")
        try:
            if isinstance(v, list):
                return "".join(chr(int(self.as_number(x))) for x in v)
            return chr(int(self.as_number(v)))
        except (ValueError, TypeError, OverflowError):
            raise V.ASError(f"Invalid character id {self.render(v)}.", -1700)

    # ---- coercion --------------------------------------------------------

    def coerce(self, v, cls: str):
        if isinstance(v, V.Unknown):
            return v
        if isinstance(v, V.ObjCRef):
            if v.value is not None:  # a bridged NSString, NSArray, NSNumber…
                inner = self.objc.unwrap(v, True)
                return V.Unknown(f"{v.label} as {term_name(cls)}") if isinstance(inner, bytes) else self.coerce(inner, cls)
            return V.Unknown(f"{v.label} as {term_name(cls)}")
        if isinstance(v, V.Specifier) and cls not in TEXT_CLASSES:
            # `desktop as alias` inside `tell application "Finder"`
            return V.Specifier(v.app, A.BinaryOp(op=B.COERCE, left=v.node, right=A.Keyword(value=cls)), unanswered=True)
        if cls in TEXT_CLASSES:
            return self.as_text(v)
        if isinstance(v, V.SymText):
            return v if cls in TEXT_CLASSES else V.Unknown(f"{self.render(v)} as {term_name(cls)}")
        if cls == "long":
            n = self.as_number(v)
            return int(round(n)) if isinstance(n, float) else n
        if cls == "nmbr":
            return self.as_number(v)
        if cls == "doub":
            n = self.as_number(v)
            return n if V.is_unknown(n) else float(n)
        if cls == "bool":
            return self.truthy(v, "as boolean")
        if cls == "list":
            if isinstance(v, list):
                return v
            if isinstance(v, V.Record):
                return list(v.fields.values())
            return [v]
        if cls == "reco":
            if isinstance(v, V.Record):
                return v
            raise V.ASError(f"Can’t make {self.render(v)} into type record.", -1700)
        if cls in FILE_CLASSES or cls == "cfol":
            if isinstance(v, V.FileRef):
                return V.FileRef(v.path, "alias" if cls == "alis" else v.kind)
            t = self.as_text(v)
            if V.is_unknown(t):
                return V.Unknown(f"{self.render(v)} as {term_name(cls)}")
            path = t if cls == "psxf" else self.vfs.norm(t)
            return V.FileRef(path if cls == "psxf" else path, "posix" if cls == "psxf" else ("alias" if cls == "alis" else "file"))
        if cls in ("rdat", "data"):
            if isinstance(v, V.RawData):
                return v
            return V.RawData("rdat", self.as_text(v).encode("utf-8"))
        if cls == "type":
            return V.Constant(V.class_code(v))
        if cls == "ldt ":
            return v if isinstance(v, V.ASDate) else self._parse_date(self.as_text(v))
        return v

    def as_text(self, v):
        if isinstance(v, (str, V.SymText, V.Unknown)):
            return v
        if isinstance(v, bool):
            return "true" if v else "false"
        if isinstance(v, int):
            return str(v)
        if isinstance(v, float):
            return _format_real(v)
        if isinstance(v, list):
            delim = self.tid[0] if isinstance(self.tid, list) and self.tid else self.tid
            delim = self.as_text(delim) if not isinstance(delim, str) else delim
            parts = [self.as_text(x) for x in v]
            out = []
            for i, p in enumerate(parts):
                if i:
                    out.append(delim)
                out.append(p)
            return V.sym_concat(*out) if out else ""
        if isinstance(v, V.FileRef):
            return self.vfs.posix_to_hfs(v.path)
        if isinstance(v, V.ASDate):
            return format_date(v.value)
        if isinstance(v, V.Constant):
            return term_name(v.code)
        if v is V.MISSING:
            return "missing value"
        if isinstance(v, V.Specifier):
            r = self.resolve(v)
            return V.Unknown(f'{v.source()} of application "{v.app}"') if isinstance(r, V.Specifier) else self.as_text(r)
        if isinstance(v, V.ObjCRef):
            if v.value is not None and not isinstance(v.value, bytes):
                return self.as_text(self.objc.unwrap(v, True))
            return V.Unknown(f"{v.label} as text")
        if isinstance(v, V.RawData):
            return V.Unknown(f"«data {v.type}…» as text")
        raise V.ASError(f"Can’t make {self.render(v)} into type text.", -1700)

    def as_number(self, v):
        if isinstance(v, bool):
            raise V.ASError(f"Can’t make {self.render(v)} into type number.", -1700)
        if isinstance(v, (int, float)):
            return v
        if isinstance(v, V.Unknown):
            return v
        if isinstance(v, V.Constant):
            if v.code in MONTHS:
                return MONTHS.index(v.code) + 1
            if v.code in WEEKDAYS:
                # AppleScript: Sunday=1, Monday=2, …, Saturday=7
                return (WEEKDAYS.index(v.code) + 2) % 7 or 7
        if isinstance(v, V.ObjCRef) and isinstance(v.value, (int, float, str)):
            return self.as_number(v.value)
        if V.is_unknown(v) or isinstance(v, V.ObjCRef):
            return V.Unknown(self.render(v).strip("«»\""))
        if isinstance(v, str):
            try:
                f = float(v.strip())
            except ValueError:
                f = None
            if f is not None and math.isfinite(f):
                # "3.0" and "1e3" become integers when they fit, as in AppleScript
                return int(f) if f.is_integer() and abs(f) <= MAX_INT else f
            raise V.ASError(f"Can’t make \"{v}\" into type number.", -1700)
        if isinstance(v, list) and len(v) == 1:
            return self.as_number(v[0])
        raise V.ASError(f"Can’t make {self.render(v)} into type number.", -1700)

    def _parse_date(self, text):
        if V.is_unknown(text):
            return V.Unknown(f"date {self.render(text)}")
        for fmt in ("%A, %B %d, %Y at %I:%M:%S %p", "%A, %B %d, %Y %I:%M:%S %p", "%B %d, %Y", "%m/%d/%Y",
                    "%Y-%m-%d", "%Y-%m-%dT%H:%M:%S"):
            try:
                return V.ASDate(_dt.datetime.strptime(str(text).strip(), fmt))
            except ValueError:
                continue
        return V.Unknown(f'date "{text}"')

    # ---- rendering -------------------------------------------------------


def _overflows(op, x, y, r) -> bool:
    """Whether an integer result becomes a real, as observed in AppleScript
    2.8: sums stay integers within 32 bits, products only below 2^28
    (unless an operand is 0 or ±1)."""
    if op in (B.ADD, B.SUB):
        return not (-(2 ** 31) <= r < 2 ** 31)
    if op is B.MUL:
        return abs(r) >= 2 ** 28 and min(abs(x), abs(y)) > 1
    return abs(r) > MAX_INT


def _format_real(f: float) -> str:
    """A real as text the way AppleScript writes it: 12 significant digits,
    `1.0e+4` notation from 10000 up and at 0.001 and below."""
    if f != f or f in (float("inf"), float("-inf")):
        return str(f)
    if f == 0:
        return "0.0"
    rounded = float(f"{f:.11e}")
    if abs(rounded) >= 1e4 or abs(rounded) <= 1e-3:
        m, e = f"{rounded:.11e}".split("e")
        m = m.rstrip("0")
        if m.endswith("."):
            m += "0"
        return f"{m}e{int(e):+d}"
    text = f"{rounded:.12g}"
    return text if ("." in text or "e" in text) else text + ".0"


def _index_number(n) -> int:
    """A number used as an index: a real is rounded half to even, as
    AppleScript does (`character 2.5` is character 2, `item 3.5` is item 4)."""
    return int(round(n)) if isinstance(n, float) else int(n)
