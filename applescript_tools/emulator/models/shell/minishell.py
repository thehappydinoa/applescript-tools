"""A tiny, side-effect-free stand-in for `/bin/sh`, used by `do shell script`.

Nothing is executed. Commands that only transform text (`echo`, `printf`,
`base64`, `xxd`, `rev`, `tr`) and commands that ask about the machine
(`whoami`, `hostname`, `sw_vers`) are answered here, so the decoding
pipelines common in obfuscated scripts work without an answers file.
File commands (`mkdir`, `touch`, `cp`, redirections) act on the emulator's
virtual filesystem. `osascript -e` and `sh -c` are emulated recursively.
Anything else raises `Unhandled`, and the caller falls back to the answers
file or an unknown value.
"""

from __future__ import annotations

import fnmatch
import posixpath
import re
import shlex
from typing import List, Optional

from applescript_tools.emulator.models.shell import recon
from applescript_tools.emulator.models.shell.builtins import Builtins
from applescript_tools.emulator.models.shell.common import (  # noqa: F401
    UNKNOWN_PLACEHOLDER, ShellContext, ShellResult, Unhandled, LoopBreak, LoopContinue, split_failure,
)
from applescript_tools.emulator.models.shell.recon import PROFILE_COMMANDS, ReconCommands
from applescript_tools.emulator.core.values import EmulatorSignal, Unknown


# commands that only compute: the ones run when a command has unknown parts
_PURE = {"echo", "printf", "base64", "xxd", "rev", "tr", "date", "whoami", "id", "hostname", "scutil", "sw_vers",
         "uuidgen", "nohup",
         "uname", "pwd", "sh", "bash", "zsh", "curl", "wget", "sleep", "grep", "egrep", "head", "tail", "wc",
         "cut", "sort", "uniq", "awk", "sed"}

# commands that pass an unknown part of their input through as it is (the
# placeholder survives): the others can't compute on one
_PASS_UNKNOWN = {"echo", "printf", "cat", "sh", "bash", "zsh", "curl", "wget", "nohup", "sleep", "osascript"}

# text tools whose output only depends on their input: no answers lookup
_PURE_TEXT = {"echo", "printf", "base64", "xxd", "rev", "tr", "grep", "egrep", "head", "tail", "wc", "cut", "sort",
              "uniq", "cat", "sh", "bash", "zsh", "true", "false"}

# words that start compound commands the mini shell doesn't run
_COMPOUND = {"for", "while", "until", "if", "case", "function", "select", "{", "(", "((", "[["}


class MiniShell(Builtins, ReconCommands):
    def __init__(self, emu, depth: int = 0, variables: Optional[dict] = None, ctx: Optional[ShellContext] = None,
                 record: bool = True):
        self.emu = emu
        self.depth = depth
        self.vfs = emu.mac.vfs
        self.profile = emu.answers.profile
        self.home = emu.mac.home
        self.vars = dict(emu.mac.environment()) if variables is None else variables
        self.ctx = ctx or ShellContext()
        self.record = record  # add commands to ctx.expanded (not for the insides of $(…))
        self.status = 0

    # ---- entry point -------------------------------------------------

    def run(self, script: str) -> ShellResult:
        if self.depth > 12:
            raise Unhandled("nesting too deep")
        script = _heredocs(script)
        out, op = [], None
        for segment, next_op in _split_commands(script):
            run_it = op is None or op in (";", "&", "\n") or (op == "&&" and self.status == 0) or (
                op == "||" and self.status != 0)
            if run_it:
                res = self._command(segment)
                out.append(res.stdout)
                # `cmd &` runs in the background: the shell goes on at once, with status 0
                self.status = 0 if next_op == "&" else res.exit
            op = next_op
        return ShellResult("".join(out), self.status)

    def subshell(self, script: str, record: bool = True) -> ShellResult:
        """Run `script` in a nested shell sharing this command's context."""
        child = MiniShell(self.emu, self.depth + 1, dict(self.vars), self.ctx, record=record and self.record)
        return child.run(script)

    def run_script(self, script: str, stdin: str = "") -> ShellResult:
        """A script given to sh/bash/zsh (`sh -c`, `| bash`): answered by a
        rule matching the whole script, else emulated."""
        self.ctx.decoded.append(script)
        reply = None if self.ctx.probe else self.emu.answers.shell(script.strip())
        if reply is not None and "stdout" in reply:
            return ShellResult(reply["stdout"], reply.get("exit", 0))
        try:
            return self.subshell(script)
        except Unhandled as e:
            if e.noted or self.ctx.probe:
                raise
            # syntax the mini shell doesn't run: the decoded script is the question
            found, typed = self.emu.answers.ask("shell", script.strip(), default="",
                                                context=[f"(the mini shell can't run this: {e})"])
            if found:
                return ShellResult(typed, 0)
            self.emu.answers.note_unanswered("shell", script.strip())
            raise Unhandled(str(e), noted=True)

    # ---- one command ---------------------------------------------------

    def _command(self, segment: str) -> ShellResult:
        first = segment.split(None, 1)[0] if segment.split() else ""
        if first in _COMPOUND or segment.lstrip().startswith(("(", "{")):
            return self._compound(segment.strip())
        expanded = self._expand(segment)
        if self.record and len(self.ctx.expanded) < 200:
            self.ctx.expanded.append(expanded)
        try:
            lex = shlex.shlex(expanded, posix=True, punctuation_chars=";&|<>")
            lex.whitespace_split = True
            lex.commenters = ""
            tokens = list(lex)
        except ValueError as e:
            raise Unhandled(f"cannot parse: {e}")
        return self._pipeline(tokens)

    # ---- compound commands ---------------------------------------------

    def _compound(self, seg: str) -> ShellResult:
        if seg.startswith(("{", "(")):
            end = _matching_paren(seg, 0) if seg[0] == "(" else _matching_brace(seg)
            if end < 0:
                raise Unhandled("unbalanced group")
            inner, after = seg[1:end], seg[end + 1:].strip()
            res = self.run(inner) if seg[0] == "{" else self.subshell(inner)
            return self._after(res, after)
        m = re.match(r"for\s+(\w+)(?:\s+in\s+(.*?))?\s*[;\n]\s*do\s(.*)\bdone\s*(.*)$", seg, re.S)
        if m:
            var, words, body, after = m.groups()
            values = shlex.split(self._expand(words or "", split=True)) if words is not None else []
            out = []
            for value in values[:10000]:
                self.vars[var] = value
                try:
                    out.append(self.run(body).stdout)
                except LoopContinue:
                    continue
                except LoopBreak:
                    break
            return self._after(ShellResult("".join(out), self.status), after)
        m = re.match(r"(while|until)\s+(.*?)[;\n]\s*do\s(.*)\bdone\s*(.*)$", seg, re.S)
        if m:
            kind, cond, body, after = m.groups()
            out = []
            for _ in range(1000):
                ok = self.run(cond).exit == 0
                if ok != (kind == "while"):
                    return self._after(ShellResult("".join(out), 0), after)
                try:
                    out.append(self.run(body).stdout)
                except LoopContinue:
                    continue
                except LoopBreak:
                    return self._after(ShellResult("".join(out), 0), after)
            raise Unhandled(f"{kind} loop did not end after 1000 iterations")
        m = re.match(r"if\s(.*)\bfi\s*(.*)$", seg, re.S)
        if m:
            return self._after(self._if(m.group(1)), m.group(2))
        m = re.match(r"case\s+(.+?)\s+in\s(.*)\besac\s*(.*)$", seg, re.S)
        if m:
            word, arms, after = m.groups()
            subject = " ".join(shlex.split(self._expand(word)))
            for arm in _split_case_arms(arms):
                patterns, _, body = arm.partition(")")
                pats = [" ".join(shlex.split(self._expand(p.strip()))) or p.strip()
                        for p in patterns.strip().lstrip("(").split("|")]
                if any(fnmatch.fnmatchcase(subject, p) for p in pats):
                    return self._after(self.run(body), after)
            return self._after(ShellResult("", 0), after)
        raise Unhandled(f"compound command: {seg.split(None, 1)[0]}")

    def _if(self, text: str) -> ShellResult:
        """`cond; then body; elif cond; then body; else body` (inside if … fi)."""
        branches, cur, section = [], {"cond": [], "body": []}, "cond"
        else_body = None
        for seg, op in _split_commands(text):
            word, _, rest = seg.partition(" ")
            if word in ("then", "else", "elif") or seg in ("then", "else"):
                kw = word
                if kw == "then":
                    section = "body"
                elif kw == "elif":
                    branches.append(cur)
                    cur, section = {"cond": [], "body": []}, "cond"
                else:
                    branches.append(cur)
                    cur, section, else_body = None, "else", []
                seg = rest.strip()
                if not seg:
                    continue
            target = else_body if section == "else" else cur[section]
            target.append((seg, op))
        if cur is not None:
            branches.append(cur)
        for branch in branches:
            if self.run(_join(branch["cond"])).exit == 0:
                return self.run(_join(branch["body"]))
        return self.run(_join(else_body)) if else_body else ShellResult("", 0)

    def _after(self, res: ShellResult, after: str) -> ShellResult:
        """Redirections or a pipeline after a compound command."""
        after = after.strip()
        if not after:
            return res
        if after.startswith("|"):
            tokens = _tokens(self._expand(after[1:]))
            stages: List[List[str]] = [[]]
            for t in tokens:
                if t == "|":
                    stages.append([])
                else:
                    stages[-1].append(t)
            stdin = res.stdout
            for argv in stages:
                res = self._simple(argv, stdin)
                stdin = res.stdout
            return res
        tokens = _tokens(self._expand(after))
        for i, t in enumerate(tokens):
            if t in (">", ">>") and i + 1 < len(tokens) and not (i and tokens[i - 1] == "2"):
                target = tokens[i + 1]
                if target != "/dev/null" and not self.ctx.probe:
                    path = self.vfs.norm(target)
                    data = res.stdout.encode("utf-8", "surrogateescape")
                    seq = self.emu.event("file_write", path=path, via="shell redirect", size=len(data))
                    self.vfs.write(path, data, append=t == ">>", seq=seq)
                return ShellResult("", res.exit)
        return res

    def _expand(self, command: str, split: bool = False) -> str:
        """Expand $VAR, ${VAR}, $?, $(…), `…` and a leading ~, outside single
        quotes. Substitutions run in a nested mini shell; their output is
        quoted so it stays one word (with `split`, unquoted results are
        split into words, as in `for x in $list`)."""
        out, i, quote = [], 0, None

        def put(value):
            if quote is None and split:
                out.append(" ".join(shlex.quote(w) for w in value.split()))
            elif quote is None:
                out.append(shlex.quote(value) if value else "''")
            else:  # inside "…": keep shlex's escapes working
                out.append(value.replace("\\", "\\\\").replace('"', '\\"'))

        while i < len(command):
            ch = command[i]
            if quote == "'":
                if ch == "'":
                    quote = None
                out.append(ch)
            elif ch == "\\" and i + 1 < len(command):
                out.append(command[i:i + 2])
                i += 1
            elif ch in "'\"" and (quote is None or quote == ch):
                quote = None if quote else ch
                out.append(ch)
            elif command.startswith("$((", i):
                end = _matching_arith(command, i + 3)
                if end < 0:
                    raise Unhandled("unbalanced $((")
                put(str(_arith_eval(command[i + 3:end], self.vars)))
                i = end + 1  # skip both closing parens
            elif command.startswith("$(", i):
                end = _matching_paren(command, i + 1)
                if end < 0:
                    raise Unhandled("unbalanced $(")
                put(self.subshell(command[i + 2:end], record=False).stdout.rstrip("\n"))
                i = end
            elif ch == "`":
                end = command.find("`", i + 1)
                if end < 0:
                    raise Unhandled("unbalanced `")
                put(self.subshell(command[i + 1:end], record=False).stdout.rstrip("\n"))
                i = end
            elif command.startswith("${", i):
                end = command.find("}", i)
                if end < 0:
                    raise Unhandled("unbalanced ${")
                put(self._parameter(command[i + 2:end]))
                i = end
            elif ch == "$":
                m = re.match(r"\$(\w+)|\$\?", command[i:])
                if not m:
                    out.append(ch)
                else:
                    name = m.group(1)
                    value = str(self.status) if name is None else self.vars.get(name, "")
                    put(value)
                    i += len(m.group(0)) - 1
            elif ch == "~" and quote is None and (i == 0 or command[i - 1] in " \t=:;|&") and (
                i + 1 == len(command) or command[i + 1] in "/ \t;|&"
            ):
                out.append(self.home)
            else:
                out.append(ch)
            i += 1
        return "".join(out)

    def _parameter(self, expr: str) -> str:
        """${var}, ${#var}, ${var:-x}, ${var-x}, ${var#pat}, ${var##pat},
        ${var%pat}, ${var%%pat}, ${var/pat/rep}, ${var//pat/rep}, ${var:i:n}."""
        if expr.startswith("#") and re.fullmatch(r"#\w+", expr):
            return str(len(self.vars.get(expr[1:], "")))
        m = re.fullmatch(r"(\w+)(.*)", expr, re.S)
        if not m:
            raise Unhandled("${" + expr + "}")
        name, op = m.groups()
        value = self.vars.get(name, "")
        if op == "":
            return value
        for prefix in (":-", "-", ":=", "="):
            if op.startswith(prefix):
                default = self._expand(op[len(prefix):])
                default = " ".join(shlex.split(default)) if default else ""
                empty = value == "" if prefix.startswith(":") else name not in self.vars
                if empty and "=" in prefix:
                    self.vars[name] = default
                return default if empty else value
        if op.startswith(("##", "%%", "#", "%")):
            longest = op[:2] in ("##", "%%")
            pat = op[2:] if longest else op[1:]
            cuts = range(len(value), -1, -1) if longest else range(0, len(value) + 1)
            for k in cuts:
                if op[0] == "#" and re.fullmatch(fnmatch.translate(pat), value[:k]):
                    return value[k:]
                if op[0] == "%" and re.fullmatch(fnmatch.translate(pat), value[len(value) - k:]):
                    return value[:len(value) - k]
            return value
        m = re.fullmatch(r"(//?)([^/]*)/?(.*)", op, re.S)
        if m:
            every, pat, rep = m.groups()
            rx = fnmatch.translate(pat)[4:-3] if pat else ""
            return re.sub(rx, lambda _: rep, value, count=0 if every == "//" else 1) if rx else value
        m = re.fullmatch(r":(-?\d+)(?::(\d+))?", op)
        if m:
            start = int(m.group(1))
            return value[start:start + int(m.group(2))] if m.group(2) else value[start:]
        raise Unhandled("${" + expr + "}")

    def _pipeline(self, tokens) -> ShellResult:
        stages: List[List[str]] = [[]]
        for t in tokens:
            if t == "|":
                stages.append([])
            else:
                stages[-1].append(t)
        stdin = ""
        res = ShellResult("")
        for argv in stages:
            res = self._simple(argv, stdin)
            stdin = res.stdout
        return res

    def _simple(self, argv, stdin) -> ShellResult:
        # redirections
        words, redirect_out, append, i = [], None, False, 0
        while i < len(argv):
            t = argv[i]
            if t in (">&", "&>", ">>&") and i + 1 < len(argv):
                if words and words[-1] in ("1", "2"):
                    words.pop()
                i += 2
                continue
            if t in (">", ">>") and i + 1 < len(argv):
                if words and words[-1] in ("2", "1", "&"):
                    fd = words.pop()
                    if fd == "2":
                        i += 2
                        continue
                redirect_out, append = argv[i + 1], t == ">>"
                i += 2
                continue
            if t == "<" and i + 1 < len(argv):
                stdin = self._read_file(argv[i + 1])
                i += 2
                continue
            if t == "&" and i + 1 < len(argv) and argv[i + 1] in (">", ">>"):
                i += 1
                continue
            words.append(t)
            i += 1
        if words and words[0] == "export":
            words = words[1:]
        assignments = []
        while words and re.fullmatch(r"[A-Za-z_]\w*=.*", words[0], re.S):
            assignments.append(words.pop(0))
        if not words:  # `e=value`: a shell variable for the next commands
            for a in assignments:
                name, _, value = a.partition("=")
                self.vars[name] = value
            return ShellResult("", 0)
        try:
            res = self._builtin(words, stdin)
        except Unhandled:
            if redirect_out not in (None, "/dev/null") and not self.ctx.probe:
                # the output is unknown, but the file is still written
                path = self.vfs.norm(redirect_out)
                seq = self.emu.event("file_write", path=path, via="shell redirect", size=None)
                self.vfs.write(path, Unknown(f"output of {' '.join(words)}"), append=append, seq=seq)
            raise
        if redirect_out is not None:
            if redirect_out != "/dev/null" and not self.ctx.probe:
                path = self.vfs.norm(redirect_out)
                data = res.stdout.encode("utf-8", "surrogateescape")
                seq = self.emu.event("file_write", path=path, via="shell redirect", size=len(data),
                                     preview=res.stdout[:200])
                self.vfs.write(path, data, append=append, seq=seq)
            res = ShellResult("", res.exit)
        return res

    def _read_file(self, path) -> str:
        f = self.vfs.read(path)
        if f is None or isinstance(f.data, Unknown):
            if not self.ctx.probe:
                # still a read attempt: it shows what the script goes after
                self.emu.event("file_read", path=self.vfs.norm(path), via="shell", found=False)
                self.emu.answers.note_unanswered("file", self.vfs.norm(path))
            raise Unhandled(f"unknown file {path}", noted=True)
        self.emu.event("file_read", path=self.vfs.norm(path), via="shell")
        return f.data.decode("utf-8", "surrogateescape")

    # ---- commands ----------------------------------------------------

    def _builtin(self, argv, stdin) -> ShellResult:
        name = posixpath.basename(argv[0])
        fn = getattr(self, "cmd_" + name.replace("-", "_").replace(".", "_"), None)
        if name in ("true", ":"):
            return ShellResult("")
        if name == "false":
            return ShellResult("", 1)
        if name == "break":
            raise LoopBreak()
        if name == "continue":
            raise LoopContinue()
        if name in ("[", "test"):
            return ShellResult("", 0 if self._test(argv[1:-1] if name == "[" else argv[1:]) else 1)
        if self.ctx.probe and name not in _PURE:
            raise Unhandled(f"{name} (not run: the command has unknown parts)")
        if self.ctx.probe and name not in _PASS_UNKNOWN and (
                UNKNOWN_PLACEHOLDER.search(stdin or "") or any(UNKNOWN_PLACEHOLDER.search(a) for a in argv[1:])):
            # a tool that transforms its input (base64, tr, cut…) can't work on a
            # placeholder: its output is unknown too
            raise Unhandled(f"{name} (its input is unknown)")
        text = shlex.join(argv)
        if not self.ctx.probe and fn is not None and name not in _PURE_TEXT:
            # an answers-file rule for this command wins over the defaults
            reply = self.emu.answers.shell(text)
            if reply is not None and "stdout" in reply:
                out = reply["stdout"]
                return ShellResult(out if out.endswith("\n") or not out else out + "\n", reply.get("exit", 0))
        if name in PROFILE_COMMANDS and not self.emu.profile_defaults:
            fn = None  # --no-defaults: a question like any unknown program
        default, default_exit, has_default = "", 0, False
        if fn is not None:
            try:
                result = fn(argv[1:], stdin)
            except recon.Unknown:
                result = None  # a variant the profile doesn't cover: ask
            except (EmulatorSignal, RecursionError):
                raise
            except Exception as e:  # a bug in the built-in: this command becomes a question
                self.emu.model_error("shell", text, e)
                result = None
            if result is not None:
                if name not in PROFILE_COMMANDS or self.ctx.probe:
                    return result
                if not self.emu.answers.wants("shell"):
                    self.ctx.profile_used.append(text)
                    return result
                # interactive: the profile's answer is only the pre-filled reply
                default, default_exit, has_default = result.stdout, result.exit, True
        elif "/" in argv[0] and not self.ctx.probe:
            # running a file, e.g. one the script downloaded or wrote
            path = self.vfs.norm(argv[0])
            f = self.vfs.read(path)
            self.emu.event("execute", path=path, args=argv[1:], in_vfs=f is not None,
                           dropped=bool(f and f.written) or None)
        # ask for this command alone
        reply = None if self.ctx.probe else self.emu.answers.shell(text)
        if reply is not None and "stdout" in reply:
            out = reply["stdout"]
            return ShellResult(out if out.endswith("\n") or not out else out + "\n", reply.get("exit", 0))
        if not self.ctx.probe:
            context = self._context() + (["default: the fake profile's answer"] if has_default else [])
            found, typed = self.emu.answers.ask("shell", text, default=default, context=context,
                                                default_exit=default_exit)
            if found:
                if has_default and typed is default:  # Enter: the profile's output and exit status
                    self.ctx.profile_used.append(text)
                    return ShellResult(default, default_exit)
                out, status = split_failure(typed)
                return ShellResult(out if out.endswith("\n") or not out else out + "\n", status)
            self.emu.answers.note_unanswered("shell", text)
        raise Unhandled(name, noted=True)

    def _context(self):
        """Prompt context: the decoded script or command this question is part of."""
        lines = []
        if self.ctx.decoded:
            lines.append("in decoded script: " + _short_line(self.ctx.decoded[-1]))
        elif self.ctx.expanded:
            lines.append("in: " + _short_line(self.ctx.expanded[-1]))
        return lines

    def _test(self, args) -> bool:
        """`[ … ]` / `test …`: string tests and file tests on the virtual disk."""
        if args[:1] == ["!"]:
            return not self._test(args[1:])
        if len(args) == 2:
            op, x = args
            if op == "-z":
                return x == ""
            if op == "-n":
                return x != ""
            if op in ("-e", "-f", "-d", "-s", "-r", "-x"):
                p = self.vfs.norm(x).rstrip("/")
                kind = {"-d": "dir", "-f": "file", "-s": "nonempty"}.get(op, "any")
                found, assumed = self.vfs.probe(p, kind)
                if not self.ctx.probe:
                    self.emu.event("file_check", path=p, test=f"test {op}", found=found, via="shell",
                                   assumed=assumed or None)
                return found
        if len(args) == 3:
            a, op, b = args
            if op in ("=", "=="):
                return a == b
            if op == "!=":
                return a != b
            if op in ("-eq", "-ne", "-lt", "-le", "-gt", "-ge"):
                try:
                    x, y = int(a), int(b)
                except ValueError:
                    raise Unhandled(f"test {a} {op} {b}")
                return {"-eq": x == y, "-ne": x != y, "-lt": x < y, "-le": x <= y, "-gt": x > y, "-ge": x >= y}[op]
        if len(args) == 1:
            return args[0] != ""
        raise Unhandled("test " + " ".join(args))

_OPENERS = {"for": "done", "while": "done", "until": "done", "select": "done", "if": "fi", "case": "esac",
            "{": "}", "(": ")"}
_KEYWORD_RE = re.compile(r"(for|while|until|select|if|case|done|fi|esac|do|then|else|elif|\{|\})(?=[\s;&|)]|$)|(\()")


def _short_line(text: str, n: int = 160) -> str:
    text = " ⏎ ".join(x.strip() for x in text.strip().splitlines())
    return text if len(text) <= n else text[:n] + "…"


_HEREDOC = re.compile(r"<<(-?)[ \t]*(['\"]?)([A-Za-z_][\w.-]*)\2")


def _heredocs(script: str) -> str:
    """`cmd <<EOF … EOF` as `printf %s '…' | cmd`: the body becomes the
    command's stdin. Variables in the body are expanded unless the
    delimiter is quoted (<<'EOF'), as in sh."""
    if "<<" not in script:
        return script
    lines = script.split("\n")
    out, i = [], 0
    while i < len(lines):
        line = lines[i]
        m = _HEREDOC.search(line)
        if not m or "<<<" in line:
            out.append(line)
            i += 1
            continue
        strip_tabs, quoted, word = m.group(1) == "-", bool(m.group(2)), m.group(3)
        body, i = [], i + 1
        while i < len(lines) and (lines[i].lstrip("\t") if strip_tabs else lines[i]) != word:
            body.append(lines[i].lstrip("\t") if strip_tabs else lines[i])
            i += 1
        i += 1  # the delimiter line
        text = "\n".join(body) + "\n"
        if quoted:
            feed = shlex.quote(text)
        else:
            feed = '"' + text.replace("\\", "\\\\").replace('"', '\\"').replace("`", "\\`") + '"'
        command = (line[:m.start()] + line[m.end():]).strip()
        out.append(f"printf '%s' {feed} | {command}")
    return "\n".join(out)


def _split_commands(script: str):
    """[(command, separator after it)] at the top level of a script:
    `;`, newlines, `&&`, `||`, `&`. Separators inside quotes, `$(…)`,
    backticks, comments and compound commands (`for … done`, `if … fi`,
    `case … esac`, `{ … }`, `( … )`) don't split: a compound command is one
    command."""
    out, cur, i, quote, depth = [], [], 0, None, 0
    closers: List[str] = []  # expected ends of the open compound commands
    at_start = True  # at the start of a command, where keywords count
    n = len(script)
    while i < n:
        ch = script[i]
        if quote is None and depth == 0 and at_start and not ch.isspace():
            m = _KEYWORD_RE.match(script, i)
            word = (m.group(1) or m.group(2)) if m else None
            if word in _OPENERS and (word != "(" or not cur or not "".join(cur).strip()):
                closers.append(_OPENERS[word])
                cur.append(word)
                i += len(word)
                continue  # still at a command start
            if word is not None and closers and word == closers[-1]:
                closers.pop()
                cur.append(word)
                i += len(word)
                at_start = False
                continue
            if word in ("do", "then", "else", "elif") and closers:
                cur.append(word)
                i += len(word)
                continue
        if quote == "'":
            quote = None if ch == "'" else quote
            cur.append(ch)
        elif ch == "\\" and i + 1 < n:
            cur.append(script[i:i + 2])
            i += 1
            at_start = False
        elif quote == '"':
            if ch == '"':
                quote = None
            elif script.startswith("$(", i):
                depth += 1
                cur.append("$")
                i += 1
                ch = "("
            elif ch == ")" and depth:
                depth -= 1
            cur.append(ch)
        elif ch in "'\"":
            quote = ch
            cur.append(ch)
            at_start = False
        elif ch == "`":
            end = script.find("`", i + 1)
            end = n - 1 if end < 0 else end
            cur.append(script[i:end + 1])
            i = end
            at_start = False
        elif script.startswith("$(", i):
            depth += 1
            cur.append("$(")
            i += 1
            at_start = False
        elif ch == ")" and depth:
            depth -= 1
            cur.append(ch)
        elif depth == 0 and ch == "#" and (i == 0 or script[i - 1] in " \t\n;"):
            nl = script.find("\n", i)
            i = (n if nl < 0 else nl) - 1
        elif depth == 0 and closers:  # inside a compound command: keep everything
            cur.append(ch)
            if ch == ")" and closers[-1] == ")":
                closers.pop()
                at_start = False
            elif ch in ";\n|&(":
                at_start = True
            elif not ch.isspace():
                at_start = False
        elif depth == 0 and (script.startswith("&&", i) or script.startswith("||", i)):
            out.append(("".join(cur), script[i:i + 2]))
            cur = []
            i += 1
            at_start = True
        elif depth == 0 and ch in ";\n" or (depth == 0 and ch == "&" and script[i - 1:i] not in (">", "<")
                                             and script[i + 1:i + 2] != ">"):
            out.append(("".join(cur), "\n" if ch == "\n" else ch))
            cur = []
            at_start = True
        else:
            cur.append(ch)
            if ch == "|":
                at_start = True
            elif not ch.isspace():
                at_start = False
        i += 1
    out.append(("".join(cur), None))
    return [(c.strip(), op) for c, op in out if c.strip()]


def _matching_brace(s: str) -> int:
    """Index of the `}` closing the `{` group that starts `s`."""
    depth, quote, i = 0, None, 0
    while i < len(s):
        ch = s[i]
        if quote == "'":
            quote = None if ch == "'" else quote
        elif ch == "\\":
            i += 1
        elif quote == '"':
            quote = None if ch == '"' else quote
        elif ch in "'\"":
            quote = ch
        elif ch == "{" and (i == 0 or s[i - 1] in " \t\n;"):
            depth += 1
        elif ch == "}" and (s[i - 1] in " \t\n;"):
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


def _split_case_arms(text: str):
    """The arms of a case body, split on `;;` outside quotes."""
    arms, cur, quote, i = [], [], None, 0
    while i < len(text):
        ch = text[i]
        if quote:
            quote = None if ch == quote else quote
        elif ch in "'\"":
            quote = ch
        elif text.startswith(";;", i):
            arms.append("".join(cur))
            cur = []
            i += 2
            continue
        cur.append(ch)
        i += 1
    arms.append("".join(cur))
    return [a.strip() for a in arms if a.strip()]


def _join(segments) -> str:
    """Segments from _split_commands back into one script."""
    out = []
    for seg, op in segments:
        out.append(seg)
        out.append(f" {op} " if op in ("&&", "||") else "\n")
    return "".join(out)


def _tokens(text: str):
    lex = shlex.shlex(text, posix=True, punctuation_chars=";&|<>")
    lex.whitespace_split = True
    lex.commenters = ""
    try:
        return list(lex)
    except ValueError as e:
        raise Unhandled(f"cannot parse: {e}")


def _matching_paren(s: str, open_index: int) -> int:
    """Index of the `)` closing the `(` at `open_index`, skipping quotes."""
    depth, quote, i = 0, None, open_index
    while i < len(s):
        ch = s[i]
        if quote == "'":
            quote = None if ch == "'" else quote
        elif ch == "\\":
            i += 1
        elif quote == '"':
            if ch == '"':
                quote = None
            elif s.startswith("$(", i):
                depth += 1
                i += 1
            elif ch == ")":
                depth -= 1
        elif ch in "'\"":
            quote = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


def _matching_arith(s: str, start: int) -> int:
    """Index of the first `)` of the `))` closing a `$((` whose content
    starts at `start`, tracking nested `(…)` inside the expression."""
    depth, i = 0, start
    while i < len(s):
        if s[i] == "(":
            depth += 1
        elif s[i] == ")":
            if depth == 0 and s[i + 1:i + 2] == ")":
                return i
            depth -= 1
        i += 1
    return -1


def _arith_eval(expr: str, variables: dict) -> int:
    """Evaluate a shell arithmetic expression (integers, + - * / % and parens).

    Variable references are resolved from `variables`; undefined or
    non-integer variables raise Unhandled so the caller falls back to the
    answers file."""
    expr = expr.strip()
    if not expr:
        raise Unhandled("empty $(( ))")
    expr = re.sub(r"\$(\w+)", lambda m: variables.get(m.group(1), ""), expr)
    expr = re.sub(r"\b([A-Za-z_]\w*)\b", lambda m: variables.get(m.group(1), m.group(0)), expr)
    if not re.fullmatch(r"[\d\s+\-*/%()]+", expr):
        raise Unhandled(f"$(( {expr} ))")
    try:
        import ast as _ast
        tree = compile(expr, "<arith>", "eval", flags=_ast.PyCF_ONLY_AST)
    except SyntaxError:
        raise Unhandled(f"$(( {expr} ))")
    return _arith_node(tree.body)


def _arith_node(node) -> int:
    import ast as _ast
    if isinstance(node, _ast.Expression):
        return _arith_node(node.body)
    if isinstance(node, _ast.Constant) and isinstance(node.value, int):
        return node.value
    if isinstance(node, _ast.UnaryOp) and isinstance(node.op, (_ast.UAdd, _ast.USub)):
        v = _arith_node(node.operand)
        return v if isinstance(node.op, _ast.UAdd) else -v
    if isinstance(node, _ast.BinOp):
        l, r = _arith_node(node.left), _arith_node(node.right)
        if isinstance(node.op, _ast.Add):
            return l + r
        if isinstance(node.op, _ast.Sub):
            return l - r
        if isinstance(node.op, _ast.Mult):
            return l * r
        if isinstance(node.op, _ast.FloorDiv):
            if r == 0:
                raise Unhandled("division by zero in $(( ))")
            return l // r
        if isinstance(node.op, _ast.Div):
            if r == 0:
                raise Unhandled("division by zero in $(( ))")
            return int(l / r)
        if isinstance(node.op, _ast.Mod):
            if r == 0:
                raise Unhandled("modulo by zero in $(( ))")
            return l % r
    raise Unhandled(f"unsupported arithmetic")


