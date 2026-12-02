"""A tree-walking AppleScript emulator over the decompiler's AST.

Nothing the script asks for is executed: `do shell script`, dialogs, Apple
events to other applications, file I/O and nested scripts are answered from
the answers file, the emulator's built-ins or placeholders, and recorded as
trace events. See `docs/emulator.md`.
"""

from __future__ import annotations

import copy
import math
import os
import re
import sys
import traceback
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

import applescript_tools.disassembler.engine.runtimeobjects as rto

from applescript_tools import ast as A
from applescript_tools.ast import BinaryOpKind as B, UnaryOpKind as U, RepeatKind as R
from applescript_tools.emulator.core import values as V
from applescript_tools.emulator.mac.answers import Answers, UserStop, parse_bool
from applescript_tools.emulator.models.apps import AppRouter
from applescript_tools.emulator.models.objc import CURRENT_APP, ObjCBridge
from applescript_tools.emulator.core.operators import MONTHS, WEEKDAYS, FILE_CLASSES, Operators
from applescript_tools.emulator.core.render import (
    clean_source, print_node, term_name, to_json, to_source, value_to_node,
)
from applescript_tools.emulator.mac.machine import Machine

# ---- control flow ----------------------------------------------------------


class _Return(V.EmulatorSignal):
    def __init__(self, value):
        self.value = value


class _ExitRepeat(V.EmulatorSignal):
    guessed = None  # the `if` header, when the exit was only reached on a guessed condition


class EmulationStop(V.EmulatorSignal):
    """Stops the whole emulation (step budget, recursion depth)."""

    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


@dataclass
class Frame:
    script: V.ScriptObject  # `me`
    root: V.ScriptObject  # the top-level script (owner of globals)
    name: str
    is_run: bool = False
    locals: Dict[str, Any] = field(default_factory=dict)
    declared_locals: set = field(default_factory=set)
    declared_globals: set = field(default_factory=set)
    result: Any = V.MISSING
    tells: List[Any] = field(default_factory=list)
    me: Optional[V.ScriptObject] = None  # `me`; `script` is where the handler is defined

    def __post_init__(self):
        if self.me is None:
            self.me = self.script


ASCR = V.Constant("ascr")  # AppleScript itself

ERROR_PARAMS = {"errn": "number", "erob": "from", "ptlr": "partial", "errt": "to"}




# event handlers as the source parser names them (`on run`, `on open theFiles`)
EVENT_HANDLER_NAMES = {"run": "aevtoapp", "open": "aevtodoc", "idle": "miscidle", "quit": "aevtquit",
                       "reopen": "aevtrapp"}


def handler_code(name) -> Optional[str]:
    """`aevtoapp` for the run handler (an event identifier from the
    decompiler, or the name `run` from the source parser), None for a user
    handler."""
    if isinstance(name, rto.Object) and isinstance(name.value, rto.EventIdentifier):
        ident = name.value.identifier
        return A.number_to_code(ident[0]) + A.number_to_code(ident[1])
    if isinstance(name, str):
        if name.startswith("event:"):  # the source parser's `on adding folder items to …`
            return name[len("event:"):]
        return EVENT_HANDLER_NAMES.get(name.lower())
    return None


class _LoopWatch:
    """Decides when a loop that keeps repeating itself is left, and when a
    guessed `exit repeat` isn't taken (docs/emulation-model.md, "Assumptions
    about control flow"). What comes after such a loop is what matters for
    triage."""

    def __init__(self, emu: "Emulator", s: A.RepeatStatement):
        self.emu, self.s = emu, s
        self.seen, self.stale = set(), 0  # the actions of earlier passes; passes in a row with nothing new
        # a polling loop that was cut and is entered again (its handler is called
        # by a loop that restarts it) is cut on its first pass that only repeats
        self.again = id(s) in emu._cut_loops
        self.statements = emu._cut_loops[id(s)][1] if self.again else set()  # the statements earlier passes ran
        self.waiting = 0  # passes in a row that waited and ran only those
        self.cut_after = 1 if self.again else WAIT_LOOP_CUT_AFTER
        self.ran = False  # whether the body ran at all

    def skips_exit(self, e: _ExitRepeat, events: list) -> bool:
        """A way out taken on a guess (`if «unknown» then exit repeat`): a loop
        over a list or a count goes on while its passes do something new, so
        the fallbacks show (the next server of a list). A retry loop, whose
        passes repeat, ends on its second."""
        if not (e.guessed and self.s.kind in (R.WITH_IN, R.WITH_COUNTER, R.TIMES)) or \
                {_signature(x) for x in events} <= self.seen:
            return False
        self.emu.event("assumption", condition=_short(e.guessed, 300), where="repeat",
                       assumed="the loop goes on (`exit repeat` not taken, to show its other passes)")
        return True

    def after_pass(self, events: list) -> bool:
        """False when the loop is cut after this pass."""
        # a loop that only repeats what it already did (retrying a dialog, polling)
        new = {_signature(e) for e in events}
        if new:
            self.stale = self.stale + 1 if new <= self.seen else 0
            self.seen.update(new)
            if self.stale >= LOOP_CUT_AFTER:
                return self._cut(f"{LOOP_CUT_AFTER} iterations in a row repeated earlier actions; "
                                 "continuing after the loop")
        # a polling or beacon loop: every pass waits (`delay`), then runs statements
        # it has already run, though their text differs each time (a timestamp, a
        # freshly encrypted message). Only loops with no fixed end: `repeat`,
        # `repeat while/until`. A loop over a list or a count ends by itself, and
        # may do new work each pass.
        statements = {(e["kind"], e.get("source")) for e in events}
        if self.s.kind in (R.FOREVER, R.WHILE, R.UNTIL) and any(e["kind"] == "delay" for e in events):
            self.waiting = self.waiting + 1 if statements <= self.statements else 0
            if self.waiting >= self.cut_after:
                self.emu._cut_loops[id(self.s)] = (self.s, self.statements)
                return self._cut(
                    "entered again after it was cut as a polling loop; continuing after the loop" if self.again else
                    f"{WAIT_LOOP_CUT_AFTER} passes in a row waited and repeated the same statements "
                    "(a polling loop); continuing after the loop")
        self.statements.update(statements)
        return True

    def _cut(self, note: str) -> bool:
        self.emu._cur = None
        self.emu.event("loop_cut", loop=_short(print_node(self.s).split("\n", 1)[0], 200), note=note)
        return False


class Emulator(Operators):
    STRICT_MODELS = False  # the default for `strict_models`

    def __init__(self, answers: Optional[Answers] = None, max_steps: int = 200_000, max_depth: int = 200,
                 unknown_branch: str = "then", script_path: Optional[str] = None,
                 keep_going: bool = False, branch_mode: Optional[str] = None, flips=frozenset(),
                 profile_defaults: bool = True, verbose_trace: bool = False, trace_defang: bool = False,
                 assume_files: bool = False, strict_models: Optional[bool] = None, stages: Optional[dict] = None):
        self.answers = answers or Answers()
        # nested stages parsed so far: source text or compiled bytes -> (AST, printed source),
        # or the error of one that can't be read.
        # The runs of --brute-force share it: a stage is parsed once, and its `if`s are
        # the same nodes in every run (`covered`).
        self.stages = stages if stages is not None else {}
        # brute force: record `if` decisions ("all", or "unknown" conditions only), invert those in `flips`
        self.branch_mode = branch_mode
        self.flips = frozenset(flips)
        self.decisions: List[dict] = []
        # Tables keyed by id(node) keep the node: a nested stage's AST can be
        # freed (`stages` is bounded), and Python gives a freed node's id to another.
        self.covered: Dict[int, list] = {}  # --brute-force: the `if` branches (blocks) that ran, by id
        # --brute-force: variable -> [(the frame it is local to, or None; decision)] of the
        # `if`s whose branches set it, until a loop reads it (`_note_loop`)
        self._setters: Dict[str, list] = {}
        self._facts: Dict[tuple, tuple] = {}  # (id(node), function) -> (node, function(node)): see `_fact`
        self._occurrences: Dict[str, int] = {}
        self.max_steps = max_steps
        self.max_depth = max_depth
        self.unknown_branch = unknown_branch
        self.script_path = script_path
        self.keep_going = keep_going  # skip statements whose errors nothing catches
        # a bug inside a model: end the run with it (tests) instead of recording it and going on
        self.strict_models = self.STRICT_MODELS if strict_models is None else strict_models
        self.profile_defaults = profile_defaults  # answer recon commands from the profile (--no-defaults: ask)
        self.verbose_trace = verbose_trace  # interactive trace: every event, with handlers
        self.trace_defang = trace_defang  # interactive trace: hxxp:// schemes (--defang all)
        self.try_depth = 0
        self.literals = set()  # string literals of the scripts, not "decoded"
        self.mac = Machine(self.answers, assume_files=assume_files)  # disk, clock, clipboard, identity
        self.trace: List[dict] = []
        self.steps = 0
        self.depth = 0
        self.tid: Any = [""]
        self.considering_case = False
        self.decoded_strings: List[str] = []
        self._decoded_seen = set()
        self.nested_scripts: List[dict] = []
        self.call_stack: List[str] = []
        self._handler_entries: Dict[int, list] = {}  # handler -> trace position at each active call
        self._handler_polls: Dict[int, tuple] = {}  # handler -> (statements seen, repeating passes, the handler)
        self._cut_loops: Dict[int, tuple] = {}  # a polling loop that was cut -> (the loop, the statements it ran)
        self._cur = None  # statement or header being executed, for event sources
        self.apps_seen: List[str] = []
        self.run_frame: Optional[Frame] = None
        self.apps = AppRouter(self)  # tell application: models/apps
        self._shown = 0  # trace events already printed before a prompt
        if self.answers.interactive:
            self.answers.before_prompt = self.show_new_events
            if self.trace_defang:
                from applescript_tools.emulator.analysis.report import defang_text

                self.answers.display = lambda text: defang_text(text, {"urls": [], "domains": [], "ips": []})
        self.objc = ObjCBridge(self)
        from applescript_tools.emulator.models.shell import Shell
        from applescript_tools.emulator.models.standard_additions import StandardAdditions

        self.shell = Shell(self)  # do shell script, Terminal's do script, NSTask
        self.additions = StandardAdditions(self)

    # ==== trace ==============================================================

    def event(self, kind: str, **data) -> int:
        seq = len(self.trace) + 1
        ev = {"seq": seq, "kind": kind, "handler": " > ".join(self.call_stack) or None, "source": self.current_source()}
        ev.update(data)
        self.trace.append(ev)
        return seq

    def show_new_events(self, out=None):
        """Print the trace events since the last prompt (interactive mode).
        The event being answered is shown in full in the summary."""
        from applescript_tools.emulator.analysis.report import defang_text, format_event, printable

        out = out or sys.stderr
        new = [e for e in self.trace[self._shown:]]
        self._shown = len(self.trace)
        lines = [format_event(e, self.verbose_trace) for e in new]
        lines = [ln for ln in lines if ln is not None]
        if not lines:
            return
        print("\n" + "-" * 30 + " trace " + "-" * 30, file=out)
        for ln in lines:
            if self.trace_defang:
                ln = defang_text(ln, {"urls": [], "domains": [], "ips": []})
            print(printable(ln), file=out)

    def update_event(self, seq: int, **data):
        self.trace[seq - 1].update(data)

    def model_error(self, model: str, what, exc: Exception) -> int:
        """A model (the shell, an app, ObjC, Standard Additions) hit a bug
        while answering `what`. It's recorded, and the caller treats the
        answer as unknown, so the rest of the script is still emulated."""
        if self.strict_models:
            raise exc
        return self.event("model_error", model=model, what=_short(str(what), 300),
                          error=f"{type(exc).__name__}: {exc}"[:300],
                          traceback="".join(traceback.format_exception(exc, limit=-4))[-1500:])

    def current_source(self):
        cur = self._cur
        if cur is None:
            return None
        if isinstance(cur, str):
            return cur
        src = print_node(cur).strip()
        return src if len(src) < 600 else src[:600] + "…"

    # the fake Mac's state, shared with every model (see mac/machine.py)
    vfs = property(lambda self: self.mac.vfs)
    home = property(lambda self: self.mac.home)
    rng = property(lambda self: self.mac.rng)
    generated = property(lambda self: self.mac.generated)
    clock = property(lambda self: self.mac.clock)
    clipboard = property(lambda self: self.mac.clipboard, lambda self, v: setattr(self.mac, "clipboard", v))

    def advance_clock(self, seconds: float):
        self.mac.advance_clock(seconds)

    def environment(self):
        return self.mac.environment()

    # ==== entry points =======================================================

    def build_script(self, script: A.Script, name: str, outer: Optional[V.ScriptObject] = None,
                     closure: Optional[Frame] = None) -> V.ScriptObject:
        so = V.ScriptObject(name=name, outer=outer, closure=closure)
        if outer is None:
            self.literals.update(_string_literals(script))
        pending = []
        for item in script.properties:
            if isinstance(item, A.VariableDeclaration) and item.is_global:
                so.declared_globals.update(n.lower() for n in item.names)
            elif isinstance(item, A.UseStatement):
                self.event("use", text=item.text)
            elif isinstance(item, (A.PropertyDecl, A.ScriptBlock)):
                pending.append(item)
        for item in script.handlers:
            if isinstance(item, A.Handler):
                code = handler_code(item.name)
                if code is None:
                    so.handlers[str(item.name).lower()] = item
                else:
                    so.event_handlers[code] = item
                    if code == "aevtoapp":
                        so.run_handler = item
            else:
                pending.append(item)
        init = Frame(script=so, root=self._root(so), name=f"<init {name}>")
        for item in pending:
            if isinstance(item, A.PropertyDecl):
                try:
                    value = self.value(item.initial_value, init)
                except V.ASError:
                    value = V.Unknown(f"property {item.name}")
                if item.name.lower() == "parent":
                    so.parent = value if isinstance(value, V.ScriptObject) else None
                else:
                    so.properties[item.name.lower()] = value
            elif isinstance(item, A.ScriptBlock):
                so.properties[item.name.lower()] = self.make_script_block(item, so, init)
        if so.run_handler is None and script.body:
            so.run_handler = script.body
        return so

    def make_script_block(self, block: A.ScriptBlock, outer: V.ScriptObject, frame: Frame) -> V.ScriptObject:
        closure = frame if frame.locals or frame.declared_locals else None
        child = self.build_script(block.script, block.name, outer=outer, closure=closure)
        if block.parent:
            try:
                parent = self.lookup(block.parent, frame)
                child.parent = parent if isinstance(parent, V.ScriptObject) else None
            except V.ASError:
                child.parent = None
        return child

    def _root(self, so: V.ScriptObject) -> V.ScriptObject:
        while so.outer is not None:
            so = so.outer
        return so

    def run(self, script: A.Script, name: str = "script", entry: Optional[str] = None, args=None):
        """Emulate a decompiled script from its run handler (or `entry`)."""
        status, result = "completed", None
        # each AppleScript call takes a dozen Python frames: make room for
        # max_depth nested handlers, so that limit (not Python's) applies
        old_limit = sys.getrecursionlimit()
        sys.setrecursionlimit(max(old_limit, 40 * self.max_depth + 2000))
        try:
            root = self.build_script(script, name)
            result = self.run_entry(root, entry, args)
        except EmulationStop as stop:
            status = "stopped: " + stop.reason
            self.event("stop", reason=stop.reason)
        except (UserStop, KeyboardInterrupt):
            status = "stopped: by the analyst"
            self.event("stop", reason="stopped at a prompt")
        except RecursionError:
            status = "stopped: nesting too deep"
            self.event("stop", reason="expressions or handler calls nested too deeply to emulate")
        except V.ASError as e:
            status = "error"
            self.event("uncaught_error", message=self.render(e.message), number=e.number, gap=e.gap)
        except Exception as e:  # an emulator bug: keep the trace so far
            status = "emulator_error"
            self.event("emulator_error", error=f"{type(e).__name__}: {e}", traceback=traceback.format_exc(limit=-8))
        finally:
            sys.setrecursionlimit(old_limit)
        self.status = status
        self.result = result
        self.root_script = locals().get("root")
        return result

    def run_entry(self, root: V.ScriptObject, entry: Optional[str] = None, args=None):
        if entry and entry.lower() in root.handlers:
            handler = root.handlers[entry.lower()]
            return self.call_handler(root, handler, list(args or []), [], name=entry)
        if entry:
            codes = {"open": "aevtodoc", "idle": "miscidle", "quit": "aevtquit", "reopen": "aevtrapp", "run": "aevtoapp"}
            code = codes.get(entry.lower(), entry)
            handler = root.event_handlers.get(code)
            if handler is None:
                raise EmulationStop(f"no handler {entry!r}")
            if code == "aevtodoc" and not args:
                args = [[V.FileRef(self.home + "/Downloads/document.txt", "alias")]]
            return self.call_handler(root, handler, list(args or []), [], name=entry, is_run=True)
        if root.run_handler is None and root.event_handlers:
            return self.run_event_handlers(root)
        return self.run_script_object(root, args)

    def run_event_handlers(self, root: V.ScriptObject):
        """A script with no run handler (a folder action, an AppleScript
        Studio app, a droplet): emulate each of its event handlers in turn,
        with unknown parameters (a document list for `open`)."""
        names = {code: name for name, code in EVENT_HANDLER_NAMES.items()}
        result = V.MISSING
        for code, handler in root.event_handlers.items():
            name = names.get(code) or term_name(code)
            self.event("event_handler", handler=name, note="the script has no run handler")
            if code == "aevtodoc":
                args = [[V.FileRef(self.home + "/Downloads/document.txt", "alias")]]
            else:
                args = [V.Unknown(f"parameter {p} of {name}") for p in handler.parameters]
            labeled = [(self._label_key(label), V.Unknown(f"parameter {var} of {name}")) for label, var in handler.labeled]
            result = self.call_handler(root, handler, args, labeled, name=name, is_run=True)
        return result

    def run_script_object(self, so: V.ScriptObject, args=None):
        if isinstance(so.run_handler, A.Handler):
            return self.call_handler(so, so.run_handler, [args] if args is not None else [], [], name="run", is_run=True)
        if isinstance(so.run_handler, list):
            frame = Frame(script=so, root=self._root(so), name="run", is_run=True)
            if so.outer is None and self.run_frame is None:
                self.run_frame = frame
            self.call_stack.append(f"{so.name}.run")
            try:
                self.exec_block(so.run_handler, frame)
            except _Return as r:
                return r.value
            finally:
                self.call_stack.pop()
            return frame.result
        self.event("note", message=f"script {so.name} has no run handler",
                   handlers=sorted(so.handlers), event_handlers=sorted(so.event_handlers))
        return V.MISSING

    # ==== nested scripts =====================================================

    def run_source(self, source: str, via: str = "run script", params=None):
        seq = self.event("run_script", via=via, language="AppleScript", source=source[:4000])
        script = self.compile_source(source, seq)
        if script is None:
            return V.Unknown(f"{via} result", seq)
        return self.run_nested(script, f"<{via} #{seq}>", seq, params)

    def run_file(self, path: str, via: str = "run script", params=None):
        seq = self.event("run_script", via=via, path=path)
        script = self.load_compiled(path, seq)
        if script is None:
            return V.Unknown(f"{via} {path}", seq)
        return self.run_nested(script, f"<{via} {os.path.basename(path)}>", seq, params)

    def run_nested(self, script: A.Script, label: str, seq: int, params=None):
        self.depth += 1
        if self.depth > 20:
            raise EmulationStop("too many nested scripts")
        saved = (self.call_stack, self._cur)
        self.call_stack = [label]
        try:
            so = self.build_script(script, label)
            return self.run_script_object(so, params)
        finally:
            self.call_stack, self._cur = saved
            self.depth -= 1

    def compile_source(self, source: str, seq: int) -> Optional[A.Script]:
        """Source text -> AST with the offline parser: nothing is launched,
        on any OS."""
        from applescript_tools.loading import parse_text

        try:
            script, decompiled = self._stage(source, parse_text)
        except Exception as e:  # nothing readable at all
            self.answers.note_unanswered("run_script", source[:2000])
            self.update_event(seq, answered_by="parse_error", error=f"{type(e).__name__}: {e}"[:500])
            return None
        self.nested_scripts.append({"event": seq, "source": decompiled})
        self.update_event(seq, answered_by="emulated", parsed=decompiled[:4000])
        if script.unparsed:
            self.update_event(seq, skipped_lines=skipped_lines(script.unparsed))
        return script

    def load_compiled(self, path: str, seq: int) -> Optional[A.Script]:
        f = self.vfs.read(path)
        if f is None or isinstance(f.data, V.Unknown):
            self.answers.note_unanswered("file", path)
            self.update_event(seq, answered_by="unanswered")
            return None
        if not f.data.startswith(b"Fasd") and b"JsOsaDAS" not in f.data[:64]:
            from applescript_tools.loading import decode_source

            return self.compile_source(decode_source(f.data), seq)  # a source-text script
        return self.decompile_bytes(f.data, seq)

    def decompile_bytes(self, data: bytes, seq: int) -> Optional[A.Script]:
        """A nested compiled script (`run script`, `load script`, «data scpt»),
        decompiled from memory."""
        from applescript_tools.loading import decompile_bytes

        if not data.startswith(b"Fasd"):
            self.update_event(seq, answered_by="unsupported", note="not a compiled AppleScript")
            return None
        try:
            script, source = self._stage(data, decompile_bytes)
        except Exception as e:
            self.update_event(seq, answered_by="decompile_error", error=f"{type(e).__name__}: {e}")
            return None
        self.nested_scripts.append({"event": seq, "source": source})
        self.update_event(seq, answered_by="emulated", decompiled=source[:4000])
        return script

    def _stage(self, key, build):
        """(AST, printed source) of a nested stage, built once per source
        text or compiled bytes (`stages`); the error, for one that can't be read."""
        stage = self.stages.get(key)
        if stage is None:
            try:
                script = build(key)
                stage = (script, script.to_source())
            except Exception as e:  # not a script: that is remembered too
                stage = e
            if len(self.stages) < MAX_STAGES:
                self.stages[key] = stage
        if isinstance(stage, Exception):
            raise stage.with_traceback(None)
        return stage

    def _fact(self, node, function):
        """`function(node)`, worked out once per run. Kept here with the
        node, not on it: the AST is the caller's, who may edit it between
        runs."""
        key = (id(node), function)
        if key not in self._facts:
            self._facts[key] = (node, function(node))
        return self._facts[key][1]

    # ==== variables ==========================================================

    def lookup(self, name: str, frame: Frame):
        key = name.lower()
        if key in frame.locals:
            return frame.locals[key]
        obj = frame.script
        while obj is not None:
            s = obj
            while isinstance(s, V.ScriptObject):
                if key in s.properties:
                    return s.properties[key]
                if key in s.handlers:
                    return V.HandlerValue(s.handlers[key], s)
                if s.closure is not None and key in s.closure.locals:
                    return s.closure.locals[key]
                s = s.parent
            obj = obj.outer
        if key in frame.root.globals:
            return frame.root.globals[key]
        if key in ("parent",):
            return frame.script.parent or ASCR
        raise V.ASError(f"The variable {name} is not defined.", -2753, gap=True)

    def assign(self, name: str, value, frame: Frame):
        key = name.lower()
        if key in frame.locals or key in frame.declared_locals:
            frame.locals[key] = value
            return
        if key in frame.declared_globals or key in frame.root.declared_globals or self._script_global(key, frame):
            frame.root.globals[key] = value
            return
        obj = frame.script
        while obj is not None:
            owner = obj.find_property_owner(key)
            if owner is not None:
                owner.properties[key] = value
                return
            if obj.closure is not None and key in obj.closure.locals:
                obj.closure.locals[key] = value
                return
            obj = obj.outer
        if frame.is_run and frame.script is frame.root:
            frame.root.globals[key] = value
        elif key in frame.root.globals and not frame.locals:
            frame.root.globals[key] = value
        else:
            frame.locals[key] = value

    def _home(self, key: str, frame: Frame) -> Optional[Frame]:
        """The frame whose locals hold `key`, as `assign` places it: the
        handler's own, or that of the handler a script object was defined in.
        None for a global or a property."""
        if key in frame.locals or key in frame.declared_locals:
            return frame
        if key in frame.declared_globals or key in frame.root.declared_globals or self._script_global(key, frame):
            return None
        obj = frame.script
        while obj is not None:
            if obj.find_property_owner(key) is not None:
                return None
            if obj.closure is not None and key in obj.closure.locals:
                return obj.closure
            obj = obj.outer
        if frame.is_run and frame.script is frame.root or key in frame.root.globals and not frame.locals:
            return None
        return frame

    def _script_global(self, key: str, frame: Frame) -> bool:
        """Whether a script object the frame runs in (or one enclosing it)
        declares `key` global (`script s … global x … end script`)."""
        obj = frame.script
        while obj is not None:
            if key in obj.declared_globals:
                return True
            obj = obj.outer
        return False

    # ==== statements =========================================================

    def exec_block(self, stmts, frame: Frame):
        for s in stmts or []:
            self.exec_stmt(s, frame)

    def _tick(self):
        self.steps += 1
        if self.steps > self.max_steps:
            raise EmulationStop(f"step limit ({self.max_steps}) reached")

    def exec_stmt(self, s, frame: Frame):
        if not self.keep_going or self.try_depth:
            return self._exec_stmt(s, frame)
        try:
            return self._exec_stmt(s, frame)
        except V.ASError as e:
            if getattr(e, "skipped", False):
                raise
            e.skipped = True
            self.event("error_skipped", message=self.render(e.message), number=e.number)

    def _exec_stmt(self, s, frame: Frame):
        self._tick()
        if isinstance(s, (A.Comment, A.EmptyStatement, A.UseStatement, A.Handler)):
            return
        if isinstance(s, A.VariableDeclaration):
            target = frame.declared_globals if s.is_global else frame.declared_locals
            target.update(n.lower() for n in s.names)
            return
        if isinstance(s, A.SetStatement):
            self._cur = s
            self.exec_set(s, frame)
            return
        if isinstance(s, A.ExprStatement):
            self._cur = s
            frame.result = self.value(s.expr, frame)
            self._note_string(frame.result, s.expr)
            return
        if isinstance(s, (A.CommandCall, A.HandlerCall)):
            self._cur = s
            frame.result = self.value(s, frame)
            return
        if isinstance(s, A.IfStatement):
            self.exec_if(s, frame)
            return
        if isinstance(s, A.RepeatStatement):
            self.exec_repeat(s, frame)
            return
        if isinstance(s, A.TryStatement):
            self.exec_try(s, frame)
            return
        if isinstance(s, A.ConsideringBlock):
            saved = self.considering_case
            if any(getattr(k, "value", None) == "conscase" for k in s.considering):
                self.considering_case = True
            if any(getattr(k, "value", None) == "conscase" for k in s.ignoring):
                self.considering_case = False
            try:
                self.exec_block(s.body, frame)
            finally:
                self.considering_case = saved
            return
        if isinstance(s, A.TimeoutBlock):
            self.exec_block(s.body, frame)
            return
        if isinstance(s, A.TellBlock):
            self._cur = "tell " + print_node(s.target)
            target = self.eval(s.target, frame)
            if isinstance(target, V.AppObject):
                self.note_app(target.name)
            frame.tells.append(target)
            try:
                self.exec_block(s.body, frame)
            finally:
                frame.tells.pop()
            return
        if isinstance(s, A.ReturnStatement):
            self._cur = s
            v = V.MISSING if s.value is None else self.value(s.value, frame)
            self._note_string(v, s.value)
            raise _Return(v)
        if isinstance(s, A.ExitRepeat):
            raise _ExitRepeat()
        if isinstance(s, A.ScriptBlock):
            frame.locals[s.name.lower()] = self.make_script_block(s, frame.script, frame)
            return
        if isinstance(s, A.PropertyDecl):
            frame.script.properties[s.name.lower()] = self.value(s.initial_value, frame)
            return
        self.event("unsupported", node=type(s).__name__)

    def exec_if(self, s: A.IfStatement, frame: Frame):
        header = "if " + print_node(s.condition) + " then"
        self._cur = header
        cond = self.value(s.condition, frame)
        guessed = False
        if V.is_unknown(cond):
            taken = self._unknown_if(header, cond)
            if taken is None:
                guessed = True
                if self.unknown_branch == "then" and _only_raises(s.then_block):
                    # a guard (`if «unknown» then error …`): taking it would end this
                    # path on a guess, so the script carries on instead. In a `try`
                    # too: --brute-force or a [[conditions]] answer shows its `on error`.
                    self.event("assumption", condition=self.render(cond), where="if",
                               assumed="false (the branch only raises an error)")
                    taken = False
                else:
                    taken = self.truthy(cond, "if")
        else:
            taken = self._known_if(header, self.truthy(cond, "if"))
        decision = None
        if self.branch_mode and (self.branch_mode == "all" or V.is_unknown(cond)):
            before = len(self.decisions)
            taken = self._decide(header, taken, V.is_unknown(cond))
            block, other = (s.then_block, s.else_block) if taken else (s.else_block, s.then_block)
            self.covered[id(block)] = block
            if len(self.decisions) > before:
                # what a flip of this decision would run instead (None: nothing),
                # and the variables its branches set
                decision = self.decisions[-1]
                decision["other"] = other or None
                for name in self._fact(s, _assigned_names):
                    self._setters.setdefault(name, []).append((self._home(name, frame), decision))
        try:
            if taken:
                self.exec_block(s.then_block, frame)
            elif s.else_block:
                self.exec_block(s.else_block, frame)
        except Exception as e:
            if decision is not None and isinstance(e, (V.ASError, _Return, _ExitRepeat)):
                # the branch left early: an error, `return`, `exit repeat` (not the
                # run being stopped: the step budget, the analyst)
                decision["abrupt"] = True
            if guessed and isinstance(e, _ExitRepeat):
                e.guessed = e.guessed or header
            raise

    def _unknown_if(self, header: str, cond) -> Optional[bool]:
        """An unknown `if` condition answered by `[[conditions]]` or at the
        prompt (always asked with --interactive); None: take the `unknown_branch`
        side (then)."""
        answered = self.answers.condition(header)
        by = "answers"
        if answered is None and self.answers.wants("if"):
            default = "t" if self.unknown_branch == "then" else "f"
            while answered is None:
                found, typed = self.answers.ask("if", header, default=default,
                                                context=[f"unknown: {self.render(cond)}", "t = then, f = else"])
                if not found:
                    break
                answered = parse_bool(typed)
            by = "interactive"
        if answered is None:
            self.answers.note_unanswered("if", header)
            return None
        self.event("assumption", condition=self.render(cond), assumed=str(answered).lower(), where="if",
                   answered_by=by)
        return answered

    def _known_if(self, header: str, value: bool) -> bool:
        """A known `if` condition: kept, unless `[[conditions]]` (with
        `known`) or the analyst (--ask all-conditionals, the real value
        pre-filled) flips it. Answers are kept per condition and value, so a loop asks again
        only when the condition evaluates differently."""
        answered = self.answers.condition(header, known=value)
        by = "answers"
        if answered is None and self.answers.wants("all-conditionals"):
            real = "then" if value else "else"
            while answered is None:
                found, typed = self.answers.ask(
                    "if", header, default="t" if value else "f", extra={"known": value},
                    context=[f"evaluates to {str(value).lower()}: the script takes the {real} branch",
                             "t = then, f = else"])
                if not found:
                    break
                answered = parse_bool(typed)
            by = "interactive"
        if answered is None or answered == value:
            return value
        self.event("forced_branch", condition=_short(header, 300), taken="then" if answered else "else",
                   occurrence=self._occurrences.get(header, 0) + 1, answered_by=by)
        return answered

    def _decide(self, header: str, taken: bool, unknown: bool) -> bool:
        """A branch point for --brute-force: keyed by the condition's text and
        how many times it was reached, so the key is the same in every run."""
        n = self._occurrences[header] = self._occurrences.get(header, 0) + 1
        key = (header, n)
        if len(self.decisions) < 500:
            self.decisions.append({"key": key, "taken": taken, "unknown": unknown})
        if key in self.flips:
            taken = not taken
            self.event("forced_branch", condition=_short(header, 300), occurrence=n, taken="then" if taken else "else")
        return taken

    def exec_set(self, s: A.SetStatement, frame: Frame):
        target = s.target.obj
        value = self.value(s.value, frame)
        self._note_string(value, s.value)
        self.assign_to(target, value, frame)
        frame.result = value

    def assign_to(self, target, value, frame: Frame):
        if isinstance(target, A.VariableRef):
            if target.name == "__it__":
                return
            self.assign(target.name, value, frame)
            return
        if isinstance(target, A.ListLiteral):  # set {a, b} to {1, 2}
            items = value if isinstance(value, list) else [value]
            for i, t in enumerate(target.elements):
                self.assign_to(t, items[i] if i < len(items) else V.MISSING, frame)
            return
        if isinstance(target, A.UnaryOp) and target.op in (U.END_OF, U.BEGINNING_OF):
            container = self.eval(target.operand, frame)
            if isinstance(container, list):
                if target.op is U.END_OF:
                    container.append(value)
                else:
                    container.insert(0, value)
                return
            if isinstance(container, (V.Specifier, V.AppObject)):
                self._app_set(container, target, value, frame)
                return
            raise V.ASError("Can’t set that.", -10006, gap=True)
        if isinstance(target, A.BinaryOp) and target.op is B.GET_PROPERTY:
            container = self.eval(target.right, frame)
            left = target.left
            if isinstance(container, V.ItemRef):
                if isinstance(left, A.Keyword) and left.value == "pcnt":
                    container.set(value)
                    return
                container = container.get()
            if isinstance(container, (V.AppObject, V.Specifier)):
                self._app_set(container, target, value, frame)
                return
            if isinstance(left, A.Keyword) and left.value == "txdl":
                self.tid = value
                return
            if isinstance(container, V.Record):
                key = self._label_key(left)
                container.fields[self._record_key(container, key)] = value
                return
            if isinstance(container, V.ScriptObject):
                if isinstance(left, A.VariableRef):
                    owner = container.find_property_owner(left.name.lower()) or container
                    owner.properties[left.name.lower()] = value
                    return
                if isinstance(left, A.Keyword):
                    # a variable whose name is a term, e.g. `set host to ...`
                    # compiles to `set «class HOST» of me to ...`
                    container.properties[_term_key(left.value)] = value
                    return
            if isinstance(container, list) and isinstance(left, A.BinaryOp) and left.op is B.GET_INDEXED:
                idx = self.value(left.right, frame)
                if isinstance(idx, int) and not isinstance(idx, bool):
                    i = self._index(idx, len(container))
                    container[i] = value
                    return
            if isinstance(left, A.Keyword) and left.value == "pcnt":
                self.assign_to(target.right, value, frame)
                return
            if V.is_unknown(container) or isinstance(container, V.ObjCRef):
                self.event("set_unknown", target=print_node(target), value=self.render(value))
                return
            if isinstance(container, V.FileRef) and frame.tells and isinstance(frame.tells[-1], V.AppObject):
                # `set name of anAlias to …` in a tell block: the application's to do
                self._app_set(frame.tells[-1], target, value, frame, item=container)
                return
            raise V.ASError(f"Can’t set {print_node(target)}.", -10006, gap=True)
        if isinstance(target, A.Keyword) and target.value == "txdl":
            self.tid = value
            return
        self.event("set_unknown", target=print_node(target), value=self.render(value))

    def _app_set(self, container, target, value, frame, item=None):
        """`item`: the file a property is set of, when it is a value (an alias) and not a specifier."""
        app = container.name if isinstance(container, V.AppObject) else container.app
        node = target
        is_property = isinstance(target, A.BinaryOp) and target.op is B.GET_PROPERTY
        if is_property:
            of = value_to_node(item) if item is not None else self._spec_node(container, target.right)
            node = A.BinaryOp(op=B.GET_PROPERTY, left=self._subst(target.left, frame), right=of)
        src = print_node(node, app)
        seq = self.event("apple_event", app=app, command=f"set {src} to {to_source(value)}", code="coresetd")
        if is_property and isinstance(target.left, A.Keyword):
            self.apps.set(app, container if item is None else item, target.left.value, value, seq)

    def exec_repeat(self, s: A.RepeatStatement, frame: Frame):
        watch = _LoopWatch(self, s)
        try:
            self._repeat(s, frame, watch)
        finally:
            if self.branch_mode:
                self._note_loop(s, frame, watch.ran)

    def _note_loop(self, s: A.RepeatStatement, frame: Frame, ran: bool):
        """--brute-force: a loop isn't flipped, so when its body didn't run,
        the `if`s before it that set what its condition, count or list reads
        are the way in (`feeds_loop`). The same variable: not one of that name
        in another handler."""
        for name in self._fact(s, _loop_names):
            setters = self._setters.get(name)
            if setters:
                home = self._home(name, frame)
                for owner, decision in setters:
                    if owner is home and not ran:
                        decision["feeds_loop"] = True
                self._setters[name] = [x for x in setters if x[0] is not home]

    def _repeat(self, s: A.RepeatStatement, frame: Frame, watch: "_LoopWatch"):
        def body():
            """One pass. False: the loop is over (`exit repeat`, or it was cut)."""
            watch.ran = True
            start = len(self.trace)
            try:
                self.exec_block(s.body, frame)
            except _ExitRepeat as e:
                if not watch.skips_exit(e, self.trace[start:]):
                    return False
            return watch.after_pass(self.trace[start:])

        k = s.kind
        if k is R.FOREVER:
            while True:
                self._tick()
                if not body():
                    break
        elif k is R.TIMES:
            n = self.as_number(self.value(s.times, frame))
            if V.is_unknown(n):
                n = self._assume_count(s)
            for _ in range(int(n)):
                self._tick()
                if not body():
                    break
        elif k in (R.WHILE, R.UNTIL):
            while True:
                self._tick()
                self._cur = ("repeat while " if k is R.WHILE else "repeat until ") + print_node(s.condition)
                c = self.value(s.condition, frame)
                if V.is_unknown(c):
                    self.event("assumption", condition=print_node(s.condition), assumed="loop ends")
                    break
                c = self.truthy(c, "repeat")
                if (k is R.WHILE and not c) or (k is R.UNTIL and c):
                    break
                if not body():
                    break
        elif k is R.WITH_COUNTER:
            var = s.counter_var.name
            start = self.as_number(self.value(s.from_expr, frame))
            stop = self.as_number(self.value(s.to_expr, frame))
            step = self.as_number(self.value(s.by_expr, frame)) if s.by_expr is not None else 1
            if V.is_unknown(start) or V.is_unknown(stop) or V.is_unknown(step):
                self.event("assumption", condition=print_node(s.to_expr), assumed="loop skipped (unknown bounds)")
                return
            if isinstance(step, float):
                step = int(step)  # AppleScript truncates the step: `by 0.5` never ends
            i = start
            while (step >= 0 and i <= stop) or (step < 0 and i >= stop):
                self._tick()
                self.assign(var, i, frame)
                if not body():
                    break
                i += step
        elif k is R.WITH_IN:
            var = s.counter_var.name
            coll = self.value(s.in_expr, frame)
            if V.is_unknown(coll):
                self.event("assumption", condition=print_node(s.in_expr), assumed="loop skipped (unknown list)")
                return
            if isinstance(coll, str):
                coll = list(coll)
            if isinstance(coll, V.Record):
                coll = list(coll.fields.values())
            if not isinstance(coll, list):
                coll = [coll]
            for i in range(len(coll)):
                self._tick()
                if i >= len(coll):
                    break
                # the loop variable is a reference: `set contents of x to ...`
                # changes the list
                self.assign(var, V.ItemRef(coll, i), frame)
                if not body():
                    break

    def _assume_count(self, s):
        self.event("assumption", condition=print_node(s.times), assumed="repeat 1 time")
        return 1

    def exec_try(self, s: A.TryStatement, frame: Frame):
        self.try_depth += 1
        try:
            self.exec_block(s.try_block, frame)
            return
        except V.ASError as e:
            error = e
            self.event("caught_error", message=self.render(e.message), number=to_json(e.number), gap=e.gap)
        finally:
            self.try_depth -= 1
        if s.on_error_var:
            for var, part in _error_vars(s.on_error_var):
                value = {"msg": error.message, "number": error.number, "from": error.offending,
                         "partial result": error.partial, "to": V.MISSING}[part]
                self.assign(var, V.MISSING if value is None else value, frame)
        self.exec_block(s.on_error_block, frame)

    # ==== expressions ========================================================

    def value(self, node, frame: Frame):
        """Evaluate and resolve object specifiers (an implicit `get`)."""
        return self.resolve(self.eval(node, frame))

    def eval(self, node, frame: Frame):
        t = type(node)
        if t is A.StringLiteral:
            return node.value
        if t is A.NumberLiteral:
            return node.value
        if t is A.BooleanLiteral:
            return node.value
        if t is A.MissingValueLiteral:
            return V.MISSING
        if t is A.ListLiteral:
            return [self.value(e, frame) for e in node.elements]
        if t is A.RecordLiteral:
            return V.Record({self._label_key(f.label): self.value(f.value, frame) for f in node.fields})
        if t is A.Keyword:
            return self.keyword(node.value, frame)
        if t is A.AppRef:
            return V.AppObject(node.name)
        if t is A.VariableRef:
            return self.variable(node.name, frame)
        if isinstance(node, A.BinaryOp):
            return self.binary(node, frame)
        if t is A.UnaryOp:
            return self.unary(node, frame)
        if t is A.Copied:
            return copy.deepcopy(self.value(node.value, frame))
        if t is A.CommandCall:
            return self.command(node, frame)
        if t is A.HandlerCall:
            return self.handler_call(node, frame)
        if t is A.RawDataLiteral:
            return V.RawData(node.type, node.data)
        if t is A.DateLiteral:
            return self._parse_date(node.text)
        if t is A.ScriptBlock:
            return self.make_script_block(node, frame.script, frame)
        return V.Unknown(f"unsupported {t.__name__}")

    def variable(self, name: str, frame: Frame):
        if name == "my":
            return frame.me
        if name == "__it__":
            return frame.tells[-1] if frame.tells else frame.me
        if name == "__unknown_reference__" or name.startswith("parent_"):
            return V.Unknown(name)
        return self.lookup(name, frame)

    def keyword(self, code: str, frame: Frame):
        consts = {"lnfd": "\n", "ret ": "\r", "tab ": "\t", "spac": " ", "quot": '"', "pi  ": math.pi,
                  "msng": V.MISSING, "hour": 3600, "min ": 60, "days": 86400, "week": 604800}
        if code in consts:
            return consts[code]
        if code == "rslt":
            return frame.result
        if code == "ascr":
            return ASCR
        if code in ("misccura", "cura"):
            return CURRENT_APP
        if code == "txdl":
            return self.tid
        return V.Constant(code)

    # ---- operators -----------------------------------------------------

    def binary(self, node: A.BinaryOp, frame: Frame):
        op = node.op
        if op is B.AND or op is B.OR:
            # an unknown operand makes the result unknown unless the other side
            # decides it, so the `if` (or loop) using it sees the unknown
            word = "and" if op is B.AND else "or"
            lv = self.value(node.left, frame)
            if V.is_unknown(lv):
                rv = self.value(node.right, frame)
                if not V.is_unknown(rv):
                    r = self.truthy(rv, "and/or")
                    if (op is B.AND and not r) or (op is B.OR and r):
                        return r
                return V.Unknown(f"{self.render(lv)} {word} {self.render(rv)}")
            left = self.truthy(lv, "and/or")
            if op is B.AND and not left:
                return False
            if op is B.OR and left:
                return True
            rv = self.value(node.right, frame)
            return rv if V.is_unknown(rv) else self.truthy(rv, "and/or")
        if op is B.GET_PROPERTY:
            return self.get_property(node.left, node.right, frame)
        if op is B.EVERY:
            container = self.eval(node.left, frame)
            if self._is_app(container):
                return self._spec(container, A.BinaryOp(op=B.EVERY, left=self._spec_node(container, node.left), right=node.right))
            return self.elements(self.resolve(container), self._class(node.right, frame))
        if op is B.WHOSE:
            container = self.eval(node.left, frame)
            if self._is_app(container):
                spec_left = container.node if isinstance(container, V.Specifier) else node.left
                return self._spec(container, A.BinaryOp(op=B.WHOSE, left=spec_left, right=node.right))
            return V.Unknown(print_node(node))
        if op in (B.GET_INDEXED, B.BY_ID, B.BY_NAME, B.THRU):
            return self.get_property(node, A.VariableRef("__it__"), frame)
        if op is B.COERCE:
            v = self.value(node.left, frame)
            return self.coerce(v, self._class(node.right, frame))
        if op in (B.BEFORE, B.AFTER, B.GENERIC_ALIAS):
            return V.Unknown(print_node(node))
        a = self.value(node.left, frame)
        b = self.value(node.right, frame)
        return self.operate(op, a, b)

    def unary(self, node: A.UnaryOp, frame: Frame):
        op = node.op
        if op is U.NOT:
            v = self.objc.as_condition(self.value(node.operand, frame))
            if V.is_unknown(v):
                return V.Unknown(f"not {self.render(v)}")
            return not self.truthy(v, "not")
        if op is U.NEG:
            v = self.as_number(self.value(node.operand, frame))
            return V.Unknown(f"-{self.render(v)}") if V.is_unknown(v) else -v
        if op is U.REFERENCE_TO:
            return self.eval(node.operand, frame)
        if op in (U.END_OF, U.BEGINNING_OF):
            v = self.value(node.operand, frame)
            if isinstance(v, list) and v:
                return v[-1] if op is U.END_OF else v[0]
            return V.Unknown(print_node(node))
        if op in (U.MIDDLE, U.SOME):
            return self.get_property(node, A.VariableRef("__it__"), frame)
        return V.Unknown(print_node(node))

    def truthy(self, v, where: str) -> bool:
        v = self.objc.as_condition(v)
        if isinstance(v, bool):
            return v
        if V.is_unknown(v):
            assumed = self.unknown_branch == "then"
            self.event("assumption", condition=self.render(v), assumed=str(assumed).lower(), where=where)
            return assumed
        if isinstance(v, str) and v.lower() in ("true", "false"):
            return v.lower() == "true"
        if isinstance(v, list) and len(v) == 1:
            return self.truthy(v[0], where)
        raise V.ASError(f"Can’t make {self.render(v)} into type boolean.", -1700)

    # ---- object access -------------------------------------------------

    def _is_app(self, v) -> bool:
        return isinstance(v, (V.AppObject, V.Specifier))

    def _spec(self, container, node) -> V.Specifier:
        app = container.name if isinstance(container, V.AppObject) else container.app
        return V.Specifier(app, node)

    def _spec_node(self, container, container_node):
        if isinstance(container, V.Specifier):
            return container.node
        if isinstance(container_node, A.VariableRef) and container_node.name == "__it__":
            return container_node
        return A.AppRef(name=container.name)

    def _subst(self, node, frame):
        """`node` with its key expressions evaluated: `file (f & "x")` ->
        `file "Macintosh HD:x"`, so specifiers print with real values."""
        if isinstance(node, A.BinaryOp) and node.op in (B.GET_INDEXED, B.BY_ID, B.BY_NAME):
            return A.BinaryOp(op=node.op, left=node.left, right=self._subst_key(node.right, frame))
        return node

    def _subst_key(self, node, frame):
        if isinstance(node, A.BinaryOp) and node.op is B.THRU:
            return A.BinaryOp(op=B.THRU, left=self._subst_key(node.left, frame), right=self._subst_key(node.right, frame))
        try:
            return value_to_node(self.value(node, frame))
        except V.ASError:
            return node

    def get_property(self, left, right, frame: Frame):
        # constructors that never depend on the container
        if isinstance(left, A.BinaryOp) and left.op is B.BY_ID and self._class(left.left, frame) in ("cha ", "TEXT", "ctxt"):
            return self._chars_by_id(self.value(left.right, frame))
        if isinstance(left, A.BinaryOp) and left.op is B.GET_INDEXED and isinstance(left.left, A.Keyword) and left.left.value == "psxf":
            return self.coerce(self.value(left.right, frame), "psxf")
        if isinstance(left, A.BinaryOp) and left.op is B.GET_INDEXED and isinstance(left.left, A.Keyword) and left.left.value == "ldt ":
            return self.coerce(self.value(left.right, frame), "ldt ")

        container = self.eval(right, frame)
        if self._is_app(container):
            node = A.BinaryOp(op=B.GET_PROPERTY, left=self._subst(left, frame), right=self._spec_node(container, right))
            return self._spec(container, node)
        container = self.resolve(container)
        if container is CURRENT_APP or isinstance(container, V.ObjCRef):
            name = left.name if isinstance(left, A.VariableRef) else print_node(left)
            if (isinstance(left, A.BinaryOp) and left.op in (B.GET_INDEXED, B.BY_NAME)
                    and isinstance(left.left, A.Keyword) and left.left.value == "pcls"):
                cls_name = self.value(left.right, frame)  # current application's class "NSString"
                if isinstance(cls_name, str):
                    name = cls_name
            if container is CURRENT_APP:
                return self.objc.class_or_constant(name)
            return V.ObjCRef(f"{container.label}'s {name}")

        if isinstance(left, A.Keyword):
            return self.prop(container, left.value, frame)
        if isinstance(left, A.VariableRef):
            return self.user_prop(container, left.name, frame)
        if isinstance(left, A.BinaryOp) and left.op in (B.GET_INDEXED, B.BY_NAME, B.BY_ID):
            cls = self._class(left.left, frame)
            key_node = left.right
            if isinstance(key_node, A.BinaryOp) and key_node.op is B.THRU:
                a = self.value(key_node.left, frame)
                b = self.value(key_node.right, frame)
                return self.element_range(container, cls, a, b)
            key = self.value(key_node, frame)
            if cls in FILE_CLASSES or cls == "cfol":
                if isinstance(container, V.ScriptObject) or container is ASCR:
                    return self.coerce(key, "alis" if cls == "alis" else cls)
            if cls == "capp" and not V.is_unknown(key):
                # `application someName`, `application id "com.x"`: chosen at run time
                name = self.as_text(key)
                self.note_app(name)
                return V.AppObject(name)
            if left.op is B.BY_NAME:
                return V.Unknown(f"{term_name(cls)} named {self.render(key)}")
            return self.element(container, cls, key)
        if isinstance(left, A.UnaryOp) and left.op in (U.MIDDLE, U.SOME):
            cls = self._class(left.operand, frame)
            items = self.elements(container, cls)
            if V.is_unknown(items) or not isinstance(items, list):
                return V.Unknown(print_node(A.BinaryOp(op=B.GET_PROPERTY, left=left, right=right)))
            if not items:
                raise V.ASError("Can’t get item of empty list.", -1728)
            return items[(len(items) + 1) // 2 - 1] if left.op is U.MIDDLE else self.rng.choice(items)
        return V.Unknown(print_node(A.BinaryOp(op=B.GET_PROPERTY, left=left, right=right)))

    def prop(self, c, code: str, frame: Frame):
        if V.is_unknown(c):
            return V.Unknown(f"{term_name(code)} of {self.render(c)}")
        if code == "txdl" and (c is ASCR or isinstance(c, V.ScriptObject)):
            return self.tid
        if code == "pcls":
            return V.Constant(V.class_code(c))
        if code == "pcnt":
            return c
        if c is ASCR:
            if code == "vers":
                return "2.8"
            if code == "pnam":
                return "AppleScript"
        if isinstance(c, (str, V.SymText)):
            if isinstance(c, V.SymText):
                return V.Unknown(f"{term_name(code)} of {self.render(c)}")
            if code == "leng":
                return len(c)
            if code == "strq":
                return "'" + c.replace("'", "'\\''") + "'"
            if code == "ID  ":
                return ord(c) if len(c) == 1 else [ord(ch) for ch in c]
            if code == "psxp":
                return self.vfs.norm(c) if ":" in c and not c.startswith("/") else c
            if code in ("ctxt", "TEXT"):
                return c
        if isinstance(c, list):
            if code == "leng":
                return len(c)
            if code == "rest":
                return c[1:]
            if code == "rvse":
                return list(reversed(c))
        if isinstance(c, V.Record):
            key = self._record_key(c, code)
            if key in c.fields:
                return c.fields[key]
            if code == "leng":
                return len(c.fields)
        if isinstance(c, V.FileRef):
            if code == "psxp":
                return c.path
            if code == "pnam":
                return os.path.basename(c.path.rstrip("/"))
            if code == "ctnr":  # container: the enclosing folder
                return V.FileRef(os.path.dirname(c.path.rstrip("/")) + "/", "alias")
            if code == "nmxt":
                return os.path.splitext(c.path.rstrip("/"))[1].lstrip(".")
        if isinstance(c, V.ASDate):
            d = c.value
            parts = {"year": d.year, "mnth": V.Constant(MONTHS[d.month - 1]), "day ": d.day,
                     "wkdy": V.Constant(WEEKDAYS[d.weekday()]), "time": d.hour * 3600 + d.minute * 60 + d.second,
                     "hour": d.hour, "min ": d.minute, "scnd": d.second,
                     "dstr": d.strftime("%A, %B ") + str(d.day) + d.strftime(", %Y"),
                     "shdt": f"{d.month}/{d.day}/{d.year % 100:02d}",
                     "tstr": d.strftime("%I:%M:%S %p").lstrip("0")}
            if code in parts:
                return parts[code]
        if isinstance(c, V.ScriptObject):
            if _term_key(code) in c.properties:
                return c.properties[_term_key(code)]
            if code == "pnam":
                return c.name
            if code == "pare":
                return c.parent or ASCR
        raise V.ASError(f"Can’t get {term_name(code)} of {self.render(c)}.", -1728, gap=not isinstance(c, V.Record))

    def user_prop(self, c, name: str, frame: Frame):
        if V.is_unknown(c):
            return V.Unknown(f"{name} of {self.render(c)}")
        if isinstance(c, V.Record):
            key = self._record_key(c, name)
            if key in c.fields:
                return c.fields[key]
        if isinstance(c, V.ScriptObject):
            owner = c.find_property_owner(name.lower())
            if owner is not None:
                return owner.properties[name.lower()]
            if frame.script is c or c is frame.root:
                return self.lookup(name, frame)
            handler, owner = c.find_handler(name.lower())
            if handler is not None:
                return V.HandlerValue(handler, owner)
        raise V.ASError(f"Can’t get {name} of {self.render(c)}.", -1728, gap=not isinstance(c, V.Record))

    def _record_key(self, rec: V.Record, key: str) -> str:
        if key in rec.fields:
            return key
        low = key.lower()
        for k in rec.fields:
            if k.lower() == low:
                return k
        if len(key) == 4:  # a term code; answers files use term names
            name = term_name(key)
            if name in rec.fields:
                return name
        return key

    def _label_key(self, label) -> str:
        if isinstance(label, A.Keyword):
            return label.value
        if isinstance(label, A.VariableRef):
            return label.name
        return print_node(label)

    def _class(self, node, frame) -> str:
        if isinstance(node, A.Keyword):
            return node.value
        v = self.value(node, frame)
        if isinstance(v, V.Constant):
            return v.code
        return str(v)

    def render(self, v) -> str:
        if isinstance(v, (V.Unknown, V.SymText, V.Specifier)):
            return '"' + v.render() + '"' if isinstance(v, V.SymText) else v.render()
        try:
            return to_source(v)
        except RecursionError:  # a list that contains itself
            return repr(v)

    def _note_string(self, v, node):
        """Remember text the script computed (not literals): decoded strings."""
        if isinstance(node, A.StringLiteral) or node is None:
            return
        if isinstance(v, V.SymText):
            v = v.render()
        if isinstance(v, str) and 4 <= len(v) <= 20000 and v not in self._decoded_seen and v not in self.literals and len(self.decoded_strings) < 1000:
            self._decoded_seen.add(v)
            self.decoded_strings.append(v)

    def note_app(self, name):
        if name not in self.apps_seen:
            self.apps_seen.append(name)

    # ==== object resolution ===================================================

    def resolve(self, v):
        if isinstance(v, V.ItemRef):
            return v.get()
        if not isinstance(v, V.Specifier) or v.unanswered:
            return v
        src = v.source()
        seq = self.event("app_get", app=v.app, specifier=src)
        self.note_app(v.app)
        found, value, by = self.apps.get(v.app, src, v.node)  # [apps] answers, then the app's model
        if not found:
            found, value = self.answers.ask("app", src, default="", app=v.app,
                                            context=[f'tell application "{v.app}" to get {src}'])
            by = "interactive"
        if not found:
            # keep the reference: it still prints as AppleScript when passed
            # to another command, and is unknown when used as a value
            v.unanswered = True
            if not _is_element(v.node):
                self.answers.note_unanswered("app", src, app=v.app)
            self.update_event(seq, answered_by="unanswered")
            return v
        value = from_json(value)
        self.update_event(seq, answered_by=by, value=to_json(value))
        return value

    # ==== handler calls =======================================================

    def handler_call(self, node: A.HandlerCall, frame: Frame):
        name = node.handler_name
        args = [self.value(a, frame) for a in node.arguments]
        labeled = [(self._label_key(lbl), self.value(v, frame)) for lbl, v in node.labeled]
        if name.startswith("continue "):
            name = name[len("continue "):]
            parent = frame.script.parent
            if isinstance(parent, V.ScriptObject):
                handler, owner = parent.find_handler(name.lower())
                if handler is not None:
                    return self.call_handler(owner, handler, args, labeled, name=name, me=frame.me)
            self.event("continue", handler=name, note="passed to AppleScript")
            return V.MISSING

        if node.target is None:
            target = frame.tells[-1] if frame.tells else frame.me
        else:
            target = self.eval(node.target, frame)

        if isinstance(target, V.ScriptObject):
            handler, owner = target.find_handler(name.lower())
            if handler is None and node.target is None:
                obj = frame.script.outer
                while obj is not None and handler is None:
                    handler, owner = obj.find_handler(name.lower())
                    obj = obj.outer
            if handler is not None:
                return self.call_handler(owner, handler, args, labeled, name=name, me=target)
            performed = self.objc.perform_selector(target, name, args)
            if performed is not None:
                return performed[0]
            if node.target is None and frame.tells and not isinstance(frame.tells[-1], V.ScriptObject):
                target = frame.tells[-1]
            else:
                seq = self.event("call_undefined", handler=name, target=self.render(target),
                                 args=[to_json(a) for a in args])
                return V.Unknown(f"{name}(…)", seq)
        if isinstance(target, V.HandlerValue):
            return self.call_handler(target.owner, target.handler, args, labeled, name=name)
        if self._is_app(target):
            app = target.name if isinstance(target, V.AppObject) else target.app
            call = f"{name}({', '.join(self.render(a) for a in args)})"
            seq = self.event("apple_event", app=app, command=call, code="handler")
            return V.Unknown(f'{call} of application "{app}"', seq)
        if isinstance(target, V.ObjCRef) or target is CURRENT_APP or V.is_unknown(target):
            base = target.label if isinstance(target, V.ObjCRef) else self.render(target)
            parts = [self.render(a) for a in args] + [f"{k}:{self.render(v)}" for k, v in labeled]
            call = f"{base}'s {name}({', '.join(parts)})"
            if V.is_unknown(target):
                seq = self.event("call_on_unknown", call=call)
                return V.Unknown(call, seq)
            return self.objc.send(target, name, args, call)
        seq = self.event("call_undefined", handler=name, target=self.render(target))
        return V.Unknown(f"{name}(…)", seq)

    def call_handler(self, owner: V.ScriptObject, handler: A.Handler, args, labeled, name: str = "",
                     me: Optional[V.ScriptObject] = None, is_run: bool = False):
        if len(self.call_stack) >= self.max_depth:
            raise EmulationStop(f"handler recursion deeper than {self.max_depth}")
        me = me or owner
        if self._polls_by_recursion(handler, name):
            return V.MISSING
        # properties named in the handler are those of the script that
        # defines it (`owner`); `me` and handler calls follow the receiver
        frame = Frame(script=owner, me=me, root=self._root(owner), name=name or str(handler.name), is_run=is_run)
        params = handler.parameters
        if (is_run and params and len(args) == 1 and isinstance(args[0], list) and len(params) == 1
                and not getattr(handler, "list_pattern", False)):
            frame.locals[params[0].lower()] = args[0]  # `on run argv`: the whole list
        elif is_run and params and len(args) == 1 and isinstance(args[0], list):
            # `on run {x, y}` (the same as `on run (x, y)`): one item each
            for i, p in enumerate(params):
                frame.locals[p.lower()] = args[0][i] if i < len(args[0]) else V.MISSING
        else:
            for i, p in enumerate(params):
                frame.locals[p.lower()] = args[i] if i < len(args) else V.MISSING
        given = {k.lower(): v for k, v in labeled}
        for label, var in handler.labeled:
            key = self._label_key(label).lower()
            frame.locals[var.lower()] = given.get(key, V.MISSING)
        if is_run and owner.outer is None and self.run_frame is None:
            self.run_frame = frame  # its variables go in the report
        label = name if name else str(handler.name)
        self.call_stack.append(label if owner is self._root(owner) else f"{owner.name}.{label}")
        saved_cur = self._cur
        entries = self._handler_entries.setdefault(id(handler), [])
        entries.append(len(self.trace))
        try:
            self.exec_block(handler.body, frame)
            result = frame.result
        except _Return as r:
            result = r.value
        finally:
            entries.pop()
            self.call_stack.pop()
            self._cur = saved_cur
        return result

    def _polls_by_recursion(self, handler: A.Handler, name: str) -> bool:
        """A handler that waits (`delay`) and then calls itself is a polling
        loop written as recursion. Like a `repeat` loop (see exec_repeat), it
        is cut once several passes in a row waited and only ran statements
        already run: the call returns without running the handler again."""
        entries = self._handler_entries.get(id(handler))
        if not entries:
            return False  # not a recursive call
        events = self.trace[entries[-1]:]
        if not any(e["kind"] == "delay" for e in events):
            return False
        seen, count, _ = self._handler_polls.setdefault(id(handler), (set(), 0, handler))
        statements = {(e["kind"], e.get("source")) for e in events}
        count = count + 1 if statements <= seen else 0
        self._handler_polls[id(handler)] = (seen | statements, count, handler)
        if count < WAIT_LOOP_CUT_AFTER:
            return False
        self.event("loop_cut", loop=f"handler {name or handler.name} calling itself",
                   note=f"{WAIT_LOOP_CUT_AFTER} passes in a row waited and repeated the same statements "
                        "(a polling loop written as recursion); not calling it again")
        return True

    # ==== commands =============================================================

    def command(self, node: A.CommandCall, frame: Frame):
        code = node.command_name
        raw_args = list(node.arguments)
        if code == "error":
            return self.cmd_error(raw_args, frame)
        direct_node = None
        if raw_args and not (isinstance(raw_args[0], A.VariableRef) and raw_args[0].name == "__it__"):
            direct_node = raw_args[0]
        param_nodes = []
        rest = raw_args[1:]
        for i in range(0, len(rest) - 1, 2):
            key = rest[i].value if isinstance(rest[i], A.Keyword) else self._label_key(rest[i])
            param_nodes.append((key, rest[i + 1]))

        local = getattr(self, "cmd_" + _ident(code), None) or self.additions.handler(code)
        tell = frame.tells[-1] if frame.tells else None
        if node.target is not None:
            tell = self.eval(node.target, frame)
        app_context = self._is_app(tell)

        # Standard Additions run here even inside `tell application` blocks
        if local is not None and code not in ("corecnte", "coregetd"):
            d = None if direct_node is None else self.value(direct_node, frame)
            p = {k: self.value(v, frame) for k, v in param_nodes}
            return local(d, p, frame)

        # otherwise an Apple event, unless `count`/`get` act on a local value
        d = None if direct_node is None else self.eval(direct_node, frame)
        if d is None and tell is not None and not app_context:
            d = tell  # `tell theList to count`
        p = [(k, self.eval(v, frame)) for k, v in param_nodes]
        if local is not None and not self._is_app(d) and not (app_context and d is None):
            return local(self.resolve(d), {k: self.resolve(v) for k, v in p}, frame)
        if code == "coregetd" and isinstance(d, V.Specifier):
            return self.resolve(d)
        if code == "aevtoapp" and isinstance(d, V.ScriptObject):
            return self.run_script_object(d)  # `run theScript`
        if not app_context and not self._is_app(d):
            if code in ("miscactv", "aevtquit", "aevtodoc", "aevtoapp"):
                self.event("command", command=print_node(node))
                return V.MISSING
            seq = self.event("command", command=self._command_source(code, d, p, None), code=code, note="not emulated")
            return V.Unknown(_short(print_node(node)), seq)
        if app_context:
            app = tell.name if isinstance(tell, V.AppObject) else tell.app
        else:
            app = d.app if isinstance(d, V.Specifier) else d.name
        self.note_app(app)
        src = self._command_source(code, d, p, app)
        seq = self.event("apple_event", app=app, command=src, code=code)
        # the app's model (models/apps), or the generic fallback
        return self.apps.command(app, code, self.resolve_args(d), {k: self.resolve_args(v) for k, v in p}, seq, src)

    def resolve_args(self, v):
        """Command arguments for an app model: references stay references."""
        if isinstance(v, V.ItemRef):
            return v.get()
        if isinstance(v, list):
            return [self.resolve_args(x) for x in v]
        return v

    def _command_source(self, code, d, params, app):
        args = [value_to_node(d) if d is not None else A.VariableRef("__it__")]
        for k, v in params:
            args.extend([A.Keyword(value=k), value_to_node(v)])
        src = print_node(A.CommandCall(command_name=code, arguments=args), app)
        return _short(clean_source(src))

    def cmd_error(self, args, frame):
        msg, params = None, {}
        if args and not (isinstance(args[0], A.Keyword) and args[0].value in ERROR_PARAMS and len(args) % 2 == 0):
            msg = self.value(args[0], frame)
            args = args[1:]
        for i in range(0, len(args) - 1, 2):
            params[getattr(args[i], "value", "")] = self.value(args[i + 1], frame)
        number = params.get("errn", -2700)
        self.event("error_raised", message=self.render(msg) if msg is not None else None, number=to_json(number))
        if msg is None:  # `error number n` with no message
            msg = "User canceled." if number == -128 else f"An error of type {to_json(number)} has occurred."
        raise V.ASError(msg, number,
                        partial=params.get("ptlr"), offending=params.get("erob"))

    # ---- Standard Additions --------------------------------------------------

    def cmd_ascrcmnt(self, d, p, frame):  # log
        self.event("log", message=self.render(d) if not isinstance(d, str) else d)
        return V.MISSING

    def cmd_corecnte(self, d, p, frame):  # count
        if V.is_unknown(d):
            return V.Unknown(f"count of {self.render(d)}")
        cls = p.get("kocl")
        if isinstance(cls, V.Constant):
            return len(self.elements(d, cls.code))
        if isinstance(d, (str, list)):
            return len(d)
        if isinstance(d, V.Record):
            return len(d.fields)
        raise V.ASError(f"Can’t count {self.render(d)}.", -1728, gap=True)

    def cmd_coregetd(self, d, p, frame):
        return self.resolve(d)

    def render_text(self, t) -> str:
        if isinstance(t, str):
            return t
        if isinstance(t, (V.SymText, V.Unknown)):
            return t.render()
        return self.render(t)

    # ==== report ================================================================

    def report(self) -> dict:
        from applescript_tools.emulator.analysis.report import build_report

        return build_report(self)


def _ident(code: str) -> str:
    return re.sub(r"[^0-9A-Za-z_]", "_", code)


def _short(s: str, n: int = 2000) -> str:
    return s if len(s) <= n else s[:n] + "…"


def preview(data) -> Optional[str]:
    if isinstance(data, V.Unknown):
        return data.render()
    try:
        return data[:300].decode("utf-8")
    except UnicodeDecodeError:
        return data[:150].hex()


def source_text(source: str) -> str:
    from applescript_tools.loading import source_text as _source_text

    return _source_text(source)


LOOP_CUT_AFTER = 30  # iterations repeating only earlier actions before a loop is cut
WAIT_LOOP_CUT_AFTER = 5  # passes that wait and repeat the same statements before a polling loop is cut
MAX_STAGES = 100  # nested stages kept parsed (`Emulator.stages`); later ones are parsed each time


def _only_raises(block) -> bool:
    """A block that is one `error` statement: `if x then error "…"`."""
    stmts = list(block or [])
    return len(stmts) == 1 and isinstance(stmts[0], A.CommandCall) and stmts[0].command_name == "error"


def _signature(e: dict) -> tuple:
    """What an event did, without its position in the trace, and without
    long numbers: a timestamp or a counter in a command (`t=1767565800`)
    doesn't make a polling loop's iterations different."""
    return tuple(re.sub(r"\d{5,}", "#", v) if isinstance(v, str) else v for v in (
        e["kind"], e.get("source"), e.get("command"), e.get("text"), str(e.get("urls")), e.get("path"),
        e.get("call"), e.get("specifier"), e.get("condition")))


def skipped_lines(unparsed, n: int = 10):
    """Lines the lenient parser skipped, for events: ["line 12: text — error"]."""
    out = [f"line {ln}: {str(text).strip()[:120]} — {str(err)[:120]}" if ln else str(err)[:200]
           for ln, text, err in unparsed[:n]]
    if len(unparsed) > n:
        out.append(f"… {len(unparsed) - n} more")
    return out


def _term_key(code: str) -> str:
    """Property key for a term-named variable stored on a script."""
    return f"«class {code}»"


def _walk(node):
    """Every node of an AST, once."""
    stack, seen = [node], set()
    while stack:
        n = stack.pop()
        if id(n) in seen:
            continue
        seen.add(id(n))
        if isinstance(n, (list, tuple)):
            stack.extend(n)
        elif isinstance(n, A.Node) or hasattr(n, "__dataclass_fields__"):
            yield n
            stack.extend(getattr(n, f) for f in n.__dataclass_fields__)


def _string_literals(script) -> set:
    """Every string literal in a script's AST."""
    return {n.value for n in _walk(script) if isinstance(n, A.StringLiteral)}


def _variables(node) -> frozenset:
    return frozenset(n.name.lower() for n in _walk(node) if isinstance(n, A.VariableRef))


def _assigned_names(s: A.IfStatement) -> frozenset:
    """The variables an `if`'s branches set."""
    return frozenset().union(*(
        _variables(n.target) for n in _walk([s.then_block, s.else_block]) if isinstance(n, A.SetStatement)))


def _loop_names(s: A.RepeatStatement) -> frozenset:
    """The variables that decide whether and how often a loop runs: its
    condition, count, bounds and list."""
    return _variables([s.condition, s.times, s.from_expr, s.to_expr, s.by_expr, s.in_expr])


def _is_element(node) -> bool:
    """`file "x" of folder "y"`: an object, not a property such as `name of x`."""
    if isinstance(node, A.BinaryOp) and node.op is B.GET_PROPERTY:
        return isinstance(node.left, (A.BinaryOp, A.UnaryOp))
    return isinstance(node, A.BinaryOp) and node.op in (B.WHOSE,)


def _error_vars(spec: str):
    """`msg number num from obj` -> [(msg, 'msg'), (num, 'number'), ...]"""
    tokens = [t for t in spec.split() if t != "the"]  # `on error the msg`
    out, i = [], 0
    labels = {"number", "from", "to"}
    if tokens and tokens[0] not in labels and not (tokens[0] == "partial" and tokens[1:2] == ["result"]):
        out.append((tokens[0], "msg"))
        i = 1
    while i < len(tokens):
        t = tokens[i]
        if t == "partial" and i + 2 < len(tokens) and tokens[i + 1] == "result":
            out.append((tokens[i + 2], "partial result"))
            i += 3
        elif t in labels and i + 1 < len(tokens):
            out.append((tokens[i + 1], t))
            i += 2
        else:
            i += 1
    return out


def from_json(v):
    """An answers-file value (TOML/JSON) as an AppleScript value."""
    if isinstance(v, dict):
        return V.Record({k: from_json(x) for k, x in v.items()})
    if isinstance(v, list):
        return [from_json(x) for x in v]
    if v is None:
        return V.MISSING
    return v
