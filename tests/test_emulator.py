"""Tests for the AppleScript emulator (applescript_tools.emulator).

Scripts are compiled run-only with osacompile, decompiled and emulated; where
osacompile isn't available (or with EMULATOR_TESTS_OFFLINE=1) they go through
the offline parser instead, so the tests run on any OS. Nothing is executed: the emulator answers shell commands, dialogs
and Apple events itself. Payloads are harmless on purpose (echo, /tmp
paths, .invalid URLs).
"""

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from applescript_tools.emulator import Emulator, emulate_file
from applescript_tools.emulator.mac.answers import Answers, _match, dump_template, load_answers, update_answers_file
from applescript_tools.emulator.cli import load_script_ast, main
from applescript_tools.emulator.analysis.report import report_json

ROOT = Path(__file__).resolve().parents[1]
# Most tests compile their script run-only with osacompile and emulate the
# decompiled result. Without osacompile (not macOS, or EMULATOR_TESTS_OFFLINE=1)
# the same source goes through the offline parser instead, so they run anywhere.
OFFLINE = sys.platform != "darwin" or os.environ.get("EMULATOR_TESTS_OFFLINE") == "1"


def compile_runonly(source: str, tmp_path: Path) -> Path:
    src = tmp_path / "t.applescript"
    src.write_text(source)
    if OFFLINE:
        return src  # emulated as source text
    out = tmp_path / "t.scpt"
    r = subprocess.run(["osacompile", "-x", "-o", str(out), str(src)], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    return out


def emulate(source: str, tmp_path: Path, answers: dict = None, **options) -> dict:
    scpt = compile_runonly(source, tmp_path)
    return emulate_file(str(scpt), answers=Answers(answers or {}), **options)


def run_vars(report):
    """Variables of the run handler (locals and globals)."""
    out = dict(report["variables"].get("globals", {}))
    out.update(report["variables"].get("run", {}))
    return out


def events(report, kind):
    return [e for e in report["events"] if e["kind"] == kind]


# ---- language -------------------------------------------------------------


def test_text_list_record_operations(tmp_path):
    r = emulate(
        '''
set AppleScript's text item delimiters to ","
set parts to text items of "a,b,c"
set AppleScript's text item delimiters to "-"
set joined to parts as text
set AppleScript's text item delimiters to ""
set sub to text 2 thru 4 of "abcdef"
set chars to characters 1 thru 3 of "xyz!"
set w to words of "one two  three"
set n to (count of parts) + ("5" as integer)
set q to quoted form of "it's"
set l to {1, 2}
set end of l to 3
set beginning of l to 0
set item 2 of l to 9
set rec to {name:"x", age:4}
set age of rec to (age of rec) + 1
set {p1, p2} to {"first", "second"}
set big to 536870911 + 1
set r1 to 7 mod 3
set r2 to 7 div 2
set r3 to 10 / 4
set cmp to "ABC" = "abc"
considering case
    set cmp2 to "ABC" = "abc"
end considering
set mixed to 1 & "a"
set lastItem to item -1 of {1, 2, 3}
set off to offset of "c" in "abc"
''',
        tmp_path,
    )
    assert r["status"] == "completed"
    v = run_vars(r)
    assert v["parts"] == ["a", "b", "c"]
    assert v["joined"] == "a-b-c"
    assert v["sub"] == "bcd"
    assert v["chars"] == ["x", "y", "z"]
    assert v["w"] == ["one", "two", "three"]
    assert v["n"] == 8
    assert v["q"] == "'it'\\''s'"
    assert v["l"] == [0, 9, 2, 3]
    assert v["rec"] == {"name": "x", "age": 5}
    assert (v["p1"], v["p2"]) == ("first", "second")
    assert v["big"] == 536870912 and isinstance(v["big"], int)  # sums stay integers (checked with osascript)
    assert (v["r1"], v["r2"], v["r3"]) == (1, 3, 2.5)
    assert v["cmp"] is True and v["cmp2"] is False
    assert v["mixed"] == [1, "a"]
    assert v["lastitem"] == 3
    assert v["off"] == 3


def test_decoders_and_decoded_strings(tmp_path):
    r = emulate(
        '''
on decode(codes, k)
    set out to ""
    repeat with c in codes
        set out to out & (character id ((c as integer) - k))
    end repeat
    return out
end decode
on swap(t, a, b)
    set AppleScript's text item delimiters to a
    set parts to text items of t
    set AppleScript's text item delimiters to b
    set t to parts as text
    set AppleScript's text item delimiters to ""
    return t
end swap
set tool to decode({104, 102, 107, 114}, 3)
set dir to swap("/tmp/XXdemoXX", "XX", "")
set ok to (ASCII character 79) & (ASCII character 75)
set word2 to string id {104, 105}
''',
        tmp_path,
    )
    v = run_vars(r)
    assert (v["tool"], v["dir"], v["ok"], v["word2"]) == ("echo", "/tmp/demo", "OK", "hi")
    # the loop's partial results are dropped; literals are not "decoded"
    assert "echo" in r["decoded_strings"]
    assert "ech" not in r["decoded_strings"]
    assert "/tmp/XXdemoXX" not in r["decoded_strings"]


def test_handlers_script_objects_closures(tmp_path):
    r = emulate(
        '''
script Base
    property label : "base"
    on describe()
        return "<" & label & ">"
    end describe
end script
on makeCounter(startAt)
    script Counter
        property parent : Base
        property label : "counter"
        property current : startAt
        on bump(k)
            set current to current + k
            return current
        end bump
        on describe()
            return "[" & continue describe() & "]"
        end describe
    end script
    return Counter
end makeCounter
on greet given name:n, greeting:g
    return g & ", " & n
end greet
set c to makeCounter(10)
c's bump(5)
tell c to bump(1)
set total to c's bump(0)
set d to c's describe()
set hello to greet given name:"bob", greeting:"hi"
''',
        tmp_path,
    )
    v = run_vars(r)
    assert v["total"] == 16
    # `label` in Base's handler is Base's property, even when called for Counter
    assert v["d"] == "[<base>]"
    assert v["hello"] == "hi, bob"


def test_try_error_and_uncaught(tmp_path):
    r = emulate(
        '''
try
    error "custom failure" number 1234
on error m number num
    set caught to m & " " & num
end try
try
    set x to item 5 of {1}
on error number e2
    set idxErr to e2
end try
error "stop here" number 42
set never to 1
''',
        tmp_path,
    )
    v = run_vars(r)
    assert v["caught"] == "custom failure 1234"
    assert v["idxerr"] == -1728
    assert r["status"] == "error"
    assert "never" not in v
    assert events(r, "uncaught_error")[0]["number"] == 42


def test_keep_going_skips_failing_statements(tmp_path):
    src = '''
set a to {name:"x"} as text
set b to "after"
'''
    r = emulate(src, tmp_path, keep_going=True)
    assert r["status"] == "completed"
    assert run_vars(r)["b"] == "after"
    assert events(r, "error_skipped")[0]["number"] == -1700


def test_step_limit_stops_infinite_loop(tmp_path):
    r = emulate("repeat\n    set x to 1\nend repeat\n", tmp_path, max_steps=500)
    assert r["status"].startswith("stopped")


# ---- environment ------------------------------------------------------------


def test_shell_builtins_and_virtual_files(tmp_path):
    r = emulate(
        '''
set b64 to do shell script "echo " & quoted form of "aGVsbG8gd29ybGQ=" & " | base64 -D"
set hexed to do shell script "printf '%s' 6d6b646972 | xxd -r -p"
set rot to do shell script "echo 'uryyb' | tr 'A-Za-z' 'N-ZA-Mn-za-m'"
set who to do shell script "whoami"
set two to do shell script "echo one; echo two"
do shell script "mkdir -p /tmp/emu_demo && echo " & quoted form of b64 & " > /tmp/emu_demo/note.txt"
set readBack to do shell script "cat /tmp/emu_demo/note.txt"
set nested to do shell script "sh -c 'echo nested'"
''',
        tmp_path,
    )
    v = run_vars(r)
    assert v["b64"] == "hello world"
    assert v["hexed"] == "mkdir"
    assert v["rot"] == "hello"
    assert v["who"] == "user"
    assert v["two"] == "one\rtwo"  # do shell script turns linefeeds into returns
    assert v["readback"] == "hello world"
    assert v["nested"] == "nested"
    dropped = {f["path"]: f for f in report_json(r)["dropped_files"]}
    assert dropped["/tmp/emu_demo/note.txt"]["text"] == "hello world\n"
    assert all(e["answered_by"] in ("builtin", "profile") for e in events(r, "shell"))
    assert [e["answered_by"] for e in events(r, "shell")][3] == "profile"  # whoami: the fake profile


def test_file_io_and_paths(tmp_path):
    r = emulate(
        '''
set home to POSIX path of (path to home folder)
set hfs to (path to desktop as text)
set f to POSIX file "/tmp/emu_demo/log.txt"
set fh to open for access f with write permission
write "line one" & linefeed to fh
write "line two" to fh starting at eof
close access fh
set content to read f
set paras to paragraphs of content
''',
        tmp_path,
    )
    v = run_vars(r)
    assert v["home"] == "/Users/user/"
    assert v["hfs"] == "Macintosh HD:Users:user:Desktop:"
    assert v["content"] == "line one\nline two"
    assert v["paras"] == ["line one", "line two"]
    assert r["iocs"]["files_written"] == ["/tmp/emu_demo/log.txt"]


def test_answers_file_rules(tmp_path):
    answers = {
        "profile": {"user": "analyst"},
        "shell": [
            {"match": "sysctl -n hw.model", "stdout": "Mac14,2"},
            {"match": "/^curl .*docs\\.example\\.invalid/", "stdout": ["first", "second"]},
            {"match": "false *", "exit": 3, "stderr": "nope"},
        ],
        "dialogs": [{"match": "/project name/i", "answers": ["demo"], "button": "Continue"}],
        "apps": {"Finder": {"name of startup disk": "Data"}},
    }
    r = emulate(
        '''
set model to do shell script "sysctl -n hw.model"
set a to do shell script "curl -s https://docs.example.invalid/a"
set b to do shell script "curl -s https://docs.example.invalid/b"
set c to do shell script "curl -s https://docs.example.invalid/c"
try
    do shell script "false x"
on error m number n
    set failed to m & n
end try
set reply to display dialog "Project name?" default answer "" buttons {"Cancel", "Continue"}
set proj to text returned of reply
set btn to button returned of reply
set who to do shell script "whoami"
tell application "Finder" to set diskName to name of startup disk
set unknownOut to do shell script "uptime"
''',
        tmp_path,
        answers,
    )
    v = run_vars(r)
    assert v["model"] == "Mac14,2"
    assert (v["a"], v["b"], v["c"]) == ("first", "second", "second")
    assert v["failed"] == "nope3"
    assert (v["proj"], v["btn"]) == ("demo", "Continue")
    assert v["who"] == "analyst"
    assert v["diskname"] == "Data"
    assert v["unknownout"] == {"unknown": "«do shell script 'uptime'»"}
    assert r["unanswered"] == [{"kind": "shell", "key": "uptime"}]
    assert r["iocs"]["urls"] == [
        "https://docs.example.invalid/a", "https://docs.example.invalid/b", "https://docs.example.invalid/c",
    ]


def test_unknown_values_propagate_and_assumptions(tmp_path):
    r = emulate(
        '''
set out to do shell script "uptime"
set msg to "up: " & out & "!"
if out contains "days" then
    set branch to "then"
else
    set branch to "else"
end if
''',
        tmp_path,
        unknown_branch="else",
    )
    v = run_vars(r)
    assert v["msg"] == {"unknown": "up: «do shell script 'uptime'»!"}
    assert v["branch"] == "else"
    assert events(r, "assumption")[0]["assumed"] == "false"


def test_apple_events_are_logged_not_sent(tmp_path):
    r = emulate(
        '''
tell application "Finder"
    make new folder at desktop with properties {name:"emu_demo"}
    set n to count (every file of desktop)
end tell
tell application "System Events"
    set procs to name of every process
end tell
''',
        tmp_path,
    )
    cmds = [e["command"] for e in events(r, "apple_event")]
    assert 'make new folder at desktop with properties {name: "emu_demo"}' in cmds
    assert "count every file of desktop" in cmds
    assert run_vars(r)["procs"] == ["Finder", "Dock", "SystemUIServer", "Safari", "Terminal"]
    assert r["iocs"]["apps"] == ["Finder", "System Events"]


def test_nested_scripts_are_parsed_offline(tmp_path):
    src = '''
set inner to run script "return \\"stage \\" & (2 * 21)"
set viaShell to do shell script "osascript -e 'return 6 * 7'"
'''
    r = emulate(src, tmp_path)
    v = run_vars(r)
    assert len(r["nested_scripts"]) == 2
    assert (v["inner"], v["viashell"]) == ("stage 42", "42")
    assert {e["answered_by"] for e in events(r, "run_script")} == {"emulated"}
    assert r["unanswered"] == []


# ---- cross-platform -----------------------------------------------------------


def test_demo_runs_and_reports(tmp_path, capsys):
    out = tmp_path / "report.json"
    code = main([str(ROOT / "demo" / "demo_runonly.scpt"), "-k", "--json", "-vv", "-o", str(out),
                 "--answers", str(tmp_path / "answers.toml"), "--update-answers"])
    data = json.loads(capsys.readouterr().out)
    assert code == 0 and data["status"] == "completed"
    shells = [e["command"] for e in data["events"] if e["kind"] == "shell"]
    assert "scutil --get LocalHostName || hostname" in shells
    assert json.loads(out.read_text())["steps"] == data["steps"]
    assert '"/path/to/Logger.scpt" = "?"' in (tmp_path / "answers.toml").read_text()
    skeleton = load_answers(str(tmp_path / "answers.toml"))
    assert "/path/to/Logger.scpt" not in skeleton.fs_files  # "?": still unanswered
    # the same run again adds nothing, and still asks the same questions
    before = (tmp_path / "answers.toml").read_text()
    main([str(ROOT / "demo" / "demo_runonly.scpt"), "-k", "--json", "-vv", "--answers", str(tmp_path / "answers.toml"),
          "--update-answers"])
    assert json.loads(capsys.readouterr().out)["unanswered"] == data["unanswered"]
    assert (tmp_path / "answers.toml").read_text() == before


def test_emulator_api_on_decompiled_ast():
    script = load_script_ast(str(ROOT / "demo" / "demo_runonly.scpt"))
    emu = Emulator(keep_going=True)
    emu.run(script)
    assert emu.status == "completed"
    assert any(e["kind"] == "app_get" for e in emu.trace)


def test_match_forms():
    assert _match("echo hi", " echo hi ")
    assert _match("curl *", "curl -s x")
    assert not _match("curl *", "wget x")
    assert _match("/^ls (\\w+)$/", "ls tmp")
    assert _match("/PASS/i", "a pass b")


def test_update_answers_file(tmp_path):
    questions = [{"kind": "shell", "key": "uptime"}, {"kind": "url", "key": "https://docs.example.invalid/*x"},
                 {"kind": "file", "key": "/tmp/emu_a.txt"}, {"kind": "file", "key": "/tmp/emu_b.txt"},
                 {"kind": "if", "key": "if x then", "known": True},
                 {"kind": "app", "key": "name of front window", "app": "System Events"}]
    path = tmp_path / "a.toml"
    path.write_text('# my notes\n[filesystem.files]\n"/tmp/emu_mine.txt" = "mine"   # kept\n')
    assert update_answers_file(str(path), questions) == (6, 0)
    text = path.read_text()
    assert "# my notes" in text and "# kept" in text
    assert text.index("emu_mine") < text.index("emu_a") < text.index("emu_b")  # appended, in order
    loaded = load_answers(str(path))  # "?" is still unanswered
    assert loaded.shell("uptime") is None and loaded.url("https://docs.example.invalid/*x") is None
    assert loaded.condition("if x then", known=True) is None
    assert loaded.app_get("System Events", "name of front window") == (False, None)
    assert set(loaded.fs_files) >= {"/tmp/emu_mine.txt"} and "/tmp/emu_a.txt" not in loaded.fs_files

    assert update_answers_file(str(path), questions) == (0, 0)  # already there
    typed = [{"kind": "shell", "key": "uptime", "value": "", "exit": 1}, {"kind": "file", "key": "/tmp/emu_a.txt",
             "value": "a"}, {"kind": "if", "key": "if x then", "known": True, "value": False}]
    assert update_answers_file(str(path), [], typed) == (0, 3)  # filled in place
    loaded = load_answers(str(path))
    assert loaded.shell("uptime")["exit"] == 1 and loaded.fs_files["/tmp/emu_a.txt"] == "a"
    assert loaded.condition("if x then", known=True) is False
    assert loaded.url("https://docs.example.invalid/*x") is None  # exact: the * isn't a glob

    path = tmp_path / "a.json"
    assert update_answers_file(str(path), questions) == (6, 0)
    assert update_answers_file(str(path), [], typed) == (0, 3)
    data = json.loads(path.read_text())
    assert data["shell"] == [{"match": "uptime", "stdout": "", "exit": 1}]
    assert data["apps"] == {"System Events": {"name of front window": "?"}}


def test_update_answers_refuses_to_break_the_file(tmp_path):
    path = tmp_path / "a.toml"
    path.write_text('[filesystem]\nfiles = { "/tmp/emu_x" = "x" }\n')  # an inline table: can't add to it
    with pytest.raises(ValueError):
        update_answers_file(str(path), [{"kind": "file", "key": "/tmp/emu_y"}])
    assert path.read_text() == '[filesystem]\nfiles = { "/tmp/emu_x" = "x" }\n'


def test_dump_template(tmp_path):
    a = Answers()
    a.note_unanswered("shell", "uptime")
    a.note_unanswered("app", "name of front window", app="Finder")
    path = tmp_path / "a.toml"
    dump_template(a.template(), str(path))
    loaded = load_answers(str(path))
    assert loaded.shell("uptime") is None and loaded.app_get("Finder", "name of front window") == (False, None)


def test_load_toml_answers(tmp_path):
    (tmp_path / "stage2.txt").write_text("from file")
    path = tmp_path / "answers.toml"
    path.write_text(
        '''
clock = "2026-02-03T04:05:06"

[profile]
user = "analyst"

[[shell]]
match = '/^ls (\\w+)$/'
stdout = ["first", "second"]

[[shell]]
match = "curl *"
stdout_file = "stage2.txt"

[apps."System Events"]
"name of every process" = ["Finder"]
'''
    )
    a = load_answers(str(path))
    assert a.profile["user"] == "analyst" and a.clock == "2026-02-03T04:05:06"
    assert [a.shell("ls tmp")["stdout"] for _ in range(3)] == ["first", "second", "second"]
    assert a.shell("curl -s x")["stdout"] == "from file"
    assert a.app_get("System Events", "name of every process") == (True, ["Finder"])


def test_variable_named_like_a_term(tmp_path):
    # `host` is a term: the compiler stores `set host to x` as a property
    # of the script, not as a variable
    r = emulate('set host to "a"\nset out to host & "b"\n', tmp_path)
    assert r["status"] == "completed"
    assert run_vars(r)["out"] == "ab"


def test_iocs_ignore_partial_strings_built_in_a_loop(tmp_path):
    codes = ", ".join(str(ord(c)) for c in "https://docs.example.invalid/x")
    r = emulate(
        f'''
set u to ""
repeat with c in {{{codes}}}
    set u to u & (character id c)
end repeat
''',
        tmp_path,
    )
    assert r["iocs"]["urls"] == ["https://docs.example.invalid/x"]
    assert r["iocs"]["domains"] == ["docs.example.invalid"]


# ---- application and ObjC models ----------------------------------------------


def test_finder_works_on_the_virtual_disk(tmp_path):
    r = emulate(
        '''
do shell script "mkdir -p ~/Documents/notes && echo hi > ~/Documents/notes/a.txt && echo yo > ~/Documents/notes/b.md"
tell application "Finder"
    set src to folder "notes" of folder "Documents" of home
    set names to name of every file of src
    make new folder at folder "tmp" of startup disk with properties {name:"emu_backup"}
    duplicate file "a.txt" of src to folder "emu_backup" of folder "tmp" of startup disk
    set copied to exists file "a.txt" of folder "emu_backup" of folder "tmp" of startup disk
    set missingOne to exists file "nope.txt" of src
    move file "b.md" of src to POSIX file "/tmp/emu_backup"
    delete file "a.txt" of src
    set remaining to name of every file of src
end tell
''',
        tmp_path,
    )
    v = run_vars(r)
    assert v["names"] == ["a.txt", "b.md"]
    assert (v["copied"], v["missingone"], v["remaining"]) == (True, False, [])
    copies = [(e["src"], e["path"], e["move"]) for e in events(r, "file_copy")]
    assert copies == [
        ("/Users/user/Documents/notes/a.txt", "/tmp/emu_backup/a.txt", False),
        ("/Users/user/Documents/notes/b.md", "/tmp/emu_backup/b.md", True),
    ]
    dropped = {f["path"]: f.get("text") for f in report_json(r)["dropped_files"]}
    assert dropped["/tmp/emu_backup/a.txt"] == "hi\n"


def test_keystrokes_paste_and_terminal(tmp_path):
    r = emulate(
        '''
set the clipboard to "echo pasted"
tell application "System Events"
    keystroke "v" using command down
    keystroke "hello"
    key code 36
end tell
tell application "Terminal" to do script "echo from terminal > /tmp/emu_t.txt"
''',
        tmp_path,
    )
    keys = events(r, "keystroke")
    assert keys[0]["paste"] == "echo pasted" and keys[0]["modifiers"] == ["command down"]
    assert [k["text"] for k in keys[1:]] == ["hello", "return"]
    shell = events(r, "shell")[0]
    assert (shell["via"], shell["command"]) == ("Terminal do script", "echo from terminal > /tmp/emu_t.txt")
    assert "/tmp/emu_t.txt" in r["iocs"]["files_written"]


def test_objc_class_by_name_and_unmodelled_results_as_booleans(tmp_path):
    r = emulate(
        '''
use framework "Foundation"
use scripting additions
set fm to current application's class "NSFileManager"'s defaultManager()
set found to (fm's fileExistsAtPath:"/tmp") as boolean
set s to (current application's class "NSString"'s stringWithString:"abc") as text
set other to current application's NSWorkspace's sharedWorkspace()'s someUnmodelledCheck()
if not other then
    set branch to "not"
else
    set branch to "other"
end if
return {found, s, branch}
''',
        tmp_path,
    )
    assert r["status"] == "completed"
    assert r["result"] == [True, "abc", "not"]
    assert events(r, "assumption")  # the unmodelled result is unknown, not an error


def test_which_finds_stock_programs():
    emu = Emulator()
    assert _sh(emu, "which zsh curl") == "/bin/zsh\n/usr/bin/curl\n"
    assert _sh(emu, 'z=$(which zsh); $z -l -c "echo hi"') == "hi\n"
    from applescript_tools.emulator.models.shell.minishell import Unhandled

    with pytest.raises(Unhandled):
        _sh(emu, "which some-tool")


def test_awk_sed_subsets():
    emu = Emulator()
    assert _sh(emu, """ioreg -l | awk -F'"' '/IOPlatformSerialNumber/{print $4; exit}'""") == "C02EMU0TEST1\n"
    assert _sh(emu, "printf 'x 1\\ny 2\\nz 3\\n' | awk '$1 != \"y\" {print $2 \"-\" NF, NR}'") == "1-2 1\n3-2 3\n"
    assert _sh(emu, "echo '  a b  ' | sed 's/^[[:space:]]*//;s/[[:space:]]*$//'") == "a b\n"
    assert _sh(emu, "printf 'k=1\\nv=2\\n' | sed -E 's/([a-z])=([0-9])/\\2:\\1 &/' | sed '1d'") == "2:v v=2\n"
    assert _sh(emu, "echo 'Hello World' | grep -o '[[:upper:]][[:lower:]]*'") == "Hello\nWorld\n"
    from applescript_tools.emulator.models.shell.minishell import Unhandled

    with pytest.raises(Unhandled):  # not modelled: a question for that command
        _sh(emu, "echo a | awk 'BEGIN{x=1} {print x}'")


def test_system_profiler_json_comes_from_the_profile():
    emu = Emulator()
    out = json.loads(_sh(emu, "system_profiler SPHardwareDataType SPSoftwareDataType -json"))
    assert out["SPHardwareDataType"][0]["serial_number"] == emu.answers.profile["serial"]
    assert out["SPSoftwareDataType"][0]["local_host_name"] == emu.answers.profile["computer_name"]


def test_objc_dates_json_and_url_requests(tmp_path):
    r = emulate(
        '''
use framework "Foundation"
use scripting additions
set fmt to current application's NSDateFormatter's alloc()'s init()
fmt's setDateFormat:"yyyy-MM-dd'T'HH:mm"
set stamp to (fmt's stringFromDate:(current application's NSDate's |date|())) as text
set info to current application's NSMutableDictionary's alloc()'s init()
info's setObject:"emu" forKey:"name"
info's setObject:{1, 2} forKey:"list"
set {body, err} to current application's NSJSONSerialization's dataWithJSONObject:info options:8 |error|:(reference)
set {parsed, err2} to current application's NSJSONSerialization's JSONObjectWithData:body options:0 |error|:(reference)
set got to (parsed's objectForKey:"name") as text
set u to current application's NSURL's alloc()'s initWithString:"https://example.invalid/post"
set req to current application's NSMutableURLRequest's alloc()'s initWithURL:u
req's setHTTPMethod:"POST"
req's setValue:"application/json" forHTTPHeaderField:"Content-Type"
req's setHTTPBody:body
set {resp, httpResp, err3} to current application's NSURLConnection's sendSynchronousRequest:req returningResponse:(reference) |error|:(reference)
return {stamp, got, err is missing value}
''',
        tmp_path,
    )
    assert r["result"] == ["2026-01-05T09:30", "emu", True]
    (net,) = events(r, "network")
    assert net["method"] == "POST" and net["urls"] == ["https://example.invalid/post"]
    assert net["headers"] == ["Content-Type: application/json"]
    assert json.loads(net["data"]) == {"name": "emu", "list": [1, 2]}


def test_perform_selector_on_the_script_runs_the_handler(tmp_path):
    r = emulate(
        '''
use framework "Foundation"
use scripting additions
property done : ""
on run
    my performSelectorOnMainThread:"work:" withObject:"hi" waitUntilDone:true
    my performSelector:"missing:" withObject:(missing value) afterDelay:1
    return done
end run
on work:x
    set done to do shell script "echo " & x
end work:
''',
        tmp_path,
    )
    assert r["result"] == "hi"
    calls = events(r, "perform_selector")
    assert [(e["handler"], e["found"]) for e in calls] == [("work_", True), ("missing_", False)]
    assert not events(r, "call_undefined")


def test_objc_models(tmp_path):
    r = emulate(
        '''
use framework "Foundation"
use scripting additions
set u to current application's NSURL's URLWithString:"https://docs.example.invalid/a.txt"
set d to current application's NSData's dataWithContentsOfURL:u
set s to (current application's NSString's alloc()'s initWithData:d encoding:4) as text
set p to current application's NSPipe's pipe()
set t to current application's NSTask's alloc()'s init()
t's setLaunchPath:"/bin/sh"
t's setArguments:{"-c", "echo from task"}
t's setStandardOutput:p
t's |launch|()
set out to (current application's NSString's alloc()'s initWithData:(p's fileHandleForReading()'s readDataToEndOfFile()) encoding:4) as text
set fm to current application's NSFileManager's defaultManager()
fm's createDirectoryAtPath:"/tmp/emu_objc" withIntermediateDirectories:true attributes:(missing value) |error|:(missing value)
set b64 to current application's NSData's alloc()'s initWithBase64EncodedString:"aGk=" options:0
b64's writeToFile:"/tmp/emu_objc/hi.txt" atomically:true
set ex to (fm's fileExistsAtPath:"/tmp/emu_objc/hi.txt") as boolean
set homeDir to (current application's NSHomeDirectory()) as text
set upper to ((current application's NSString's stringWithString:"abc")'s uppercaseString()) as text
set unknownCall to current application's NSSomethingElse's doThing()
''',
        tmp_path,
        {"urls": [{"match": "https://docs.example.invalid/*", "body": "downloaded"}]},
    )
    v = run_vars(r)
    assert v["s"] == "downloaded"
    assert v["out"] == "from task\n"
    assert (v["ex"], v["homedir"], v["upper"]) == (True, "/Users/user", "ABC")
    assert v["unknowncall"] == {"objc": "current application's NSSomethingElse's doThing()"}
    assert events(r, "shell")[0]["via"] == "NSTask"
    assert r["iocs"]["urls"] == ["https://docs.example.invalid/a.txt"]
    dropped = {f["path"]: f.get("text") for f in report_json(r)["dropped_files"]}
    assert dropped["/tmp/emu_objc/hi.txt"] == "hi"


def test_curl_uses_url_answers(tmp_path):
    r = emulate(
        'set body to do shell script "curl -s https://docs.example.invalid/x"\n'
        'do shell script "curl -s -o /tmp/emu_dl.txt https://docs.example.invalid/x"\n'
        'set other to do shell script "curl -s https://other.example.invalid/"\n',
        tmp_path,
        {"urls": [{"match": "https://docs.example.invalid/*", "body": "page"}]},
    )
    v = run_vars(r)
    assert v["body"] == "page"
    assert {f["path"]: f.get("text") for f in report_json(r)["dropped_files"]}["/tmp/emu_dl.txt"] == "page"
    # asked once, as a URL: a [[urls]] answer covers the curl command too
    assert r["unanswered"] == [{"kind": "url", "key": "https://other.example.invalid/"}]


# ---- zipped samples --------------------------------------------------------------


def _zip(tmp_path, password, *members):
    """A zip encrypted the standard way (as `zip -P` does)."""
    if not shutil.which("zip"):
        pytest.skip("needs the zip command")
    for name, src in members:
        dst = tmp_path / "content" / name
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes(Path(src).read_bytes() if isinstance(src, Path) else src)
    out = tmp_path / "sample.zip"
    subprocess.run(["zip", "-q", "-r", "-P", password, str(out), "."], cwd=tmp_path / "content", check=True)
    return out


def test_zipped_sample_with_default_password(tmp_path):
    demo = ROOT / "demo" / "demo_runonly.scpt"
    z = _zip(tmp_path, "infected", ("Demo.app/Contents/Resources/Scripts/main.scpt", demo),
             ("Demo.app/Contents/Resources/notes.txt", b"extra"))
    r = emulate_file(str(z), keep_going=True)
    assert r["status"] == "completed"
    assert "Demo.app/Contents/Resources/Scripts/main.scpt" in r["events"][0]["message"]
    assert "sample.zip" not in r["iocs"]["domains"]  # the emulator's note is not an IOC
    assert any(e["kind"] == "shell" for e in r["events"])


def test_zip_errors(tmp_path):
    demo = ROOT / "demo" / "demo_runonly.scpt"
    z = _zip(tmp_path, "secret", ("a.scpt", demo), ("b.scpt", demo))
    with pytest.raises(SystemExit, match="Bad password"):
        emulate_file(str(z))
    with pytest.raises(SystemExit, match="several scripts"):
        emulate_file(str(z), zip_password="secret")
    r = emulate_file(str(z), zip_password="secret", member="b.scpt", keep_going=True)
    assert r["status"] == "completed"


def test_aes_zip(tmp_path):
    pyzipper = pytest.importorskip("pyzipper")
    out = tmp_path / "aes.zip"
    with pyzipper.AESZipFile(out, "w", compression=pyzipper.ZIP_DEFLATED, encryption=pyzipper.WZ_AES) as zf:
        zf.setpassword(b"infected")
        zf.write(ROOT / "demo" / "demo_runonly.scpt", "demo.scpt")
    assert emulate_file(str(out), keep_going=True)["status"] == "completed"


# ---- decoding shell pipelines ---------------------------------------------------


def _b64(s: str) -> str:
    import base64

    return base64.b64encode(s.encode()).decode()


def test_shell_decoding_pipelines(tmp_path):
    host, path = _b64("docs.example.invalid"), _b64("api/v1")
    r = emulate(
        f'''
set a to do shell script "echo '{_b64("echo hi; whoami")}' | base64 -d | bash 2>/dev/null || echo 'Unknown'"
set b to do shell script "e=$(printf {host}|base64 -d); p=$(printf {path}|base64 -d); curl -s -A 'curl/8.0' \\"https://$e/$p\\" 2>/dev/null"
set c to do shell script "x=''; [ -z \\"$x\\" ] && x='N/A'; echo $x"
set d to do shell script "echo '{_b64('m=$(uptime); echo "up: $m"')}' | base64 -d | bash"
set f to do shell script "echo '{_b64('r=""; for n in a b; do r="$r$n"; done; echo $r')}' | base64 -d | bash"
set g to do shell script "e=$(printf {host}|base64 -d); curl -s \\"https://$e/q\\" -H 'Accept: text/plain' -o /tmp/emu_" & d
''',
        tmp_path,
    )
    v = run_vars(r)
    assert (v["a"], v["c"], v["f"]) == ("hi\ruser", "N/A", "ab")
    shells = events(r, "shell")
    assert shells[0]["decoded"] == ["echo hi; whoami"]
    assert shells[1]["expanded"] == [
        "e=docs.example.invalid", "p=api/v1",
        "curl -s -A 'curl/8.0' \"https://docs.example.invalid/api/v1\" 2>/dev/null",
    ]
    # the innermost questions, not the encoded commands
    assert [(q["kind"], q["key"]) for q in r["unanswered"]] == [
        ("url", "https://docs.example.invalid/api/v1"),
        ("shell", "uptime"),
    ]
    # a command with an unknown part is still decoded for its IOCs, but answers and writes nothing
    partial = [e for e in events(r, "network") if e.get("partial")]
    assert partial[0]["urls"] == ["https://docs.example.invalid/q"] and partial[0]["headers"] == ["Accept: text/plain"]
    assert not report_json(r)["dropped_files"]
    assert r["iocs"]["domains"] == ["docs.example.invalid"]
    assert all("$" not in u for u in r["iocs"]["urls"])


def test_answering_a_command_inside_a_decoded_script(tmp_path):
    src = f'''set d to do shell script "echo '{_b64('m=$(uptime); echo "up: $m"')}' | base64 -d | bash"\n'''
    r = emulate(src, tmp_path, {"shell": [{"match": "uptime", "stdout": "10:00 up 5 days"}]})
    assert run_vars(r)["d"] == "up: 10:00 up 5 days"
    assert r["unanswered"] == []


def test_curl_flags():
    from applescript_tools.emulator.models.shell.builtins import _curl_flags

    assert _curl_flags(["-s", "-A", "agent", "-H", "Accept: x", "-H", "X-Y: z", "-o", "/tmp/f", "https://a.invalid"]) == {
        "user_agent": "agent", "headers": ["Accept: x", "X-Y: z"], "output": "/tmp/f",
    }


def test_text_builtins():
    from applescript_tools.emulator.models.shell.minishell import MiniShell

    emu = Emulator()
    sh = lambda cmd: MiniShell(emu).run(cmd)  # noqa: E731
    assert sh("printf 'a\\nB\\nab\\n' | grep -i b").stdout == "B\nab\n"
    assert sh("printf 'a\\nb\\n' | grep -Eq 'x|b' && echo yes").stdout == "yes\n"
    assert sh("printf 'a\\nb\\n' | grep -c a").stdout == "1\n"
    assert sh("printf '3\\n1\\n2\\n1\\n' | sort | uniq | head -n 2").stdout == "1\n2\n"
    assert sh("echo a:b:c | cut -d: -f2-").stdout == "b:c\n"
    assert sh("printf 'x\\ny\\n' | wc -l").stdout.strip() == "2"
    assert sh("pgrep -f Safari >/dev/null && echo running").stdout == "running\n"
    assert sh("pgrep -f NotRunning || echo none").stdout == "none\n"


def test_compound_shell_commands():
    from applescript_tools.emulator.models.shell.minishell import MiniShell

    sh = lambda cmd: MiniShell(Emulator()).run(cmd).stdout  # noqa: E731
    assert sh("v=0; { pgrep -f NoSuch || pgrep -f Safari; } >/dev/null 2>&1 && v=1; echo $v") == "1\n"
    assert sh('r=""; for p in "a:1" "b:2"; do n=$(echo $p | cut -d: -f1); r="$r$n"; done; echo $r') == "ab\n"
    assert sh("l='x y z'; for w in $l; do printf %s $w; done") == "xyz"
    assert sh("m=MacBookPro18,1; case $m in MacBookAir*) echo Air;; MacBookPro*) echo Pro;; *) echo $m;; esac") == "Pro\n"
    assert sh("if [ -n '' ]; then echo a; elif [ 1 -eq 1 ]; then echo b; else echo c; fi") == "b\n"
    assert sh("i=0; while [ $i -lt 3 ]; do i=$(echo $i | tr 012 123); done; echo $i") == "3\n"
    assert sh("(echo a; echo b) | wc -l").strip() == "2"


def test_parameter_expansion_and_break():
    from applescript_tools.emulator.models.shell.minishell import MiniShell

    sh = lambda cmd: MiniShell(Emulator()).run(cmd).stdout  # noqa: E731
    assert sh('p="Name:abc:def"; echo "${p%%:*} ${p%:*} ${p#*:} ${p##*:} ${#p}"') == "Name Name:abc abc:def def 12\n"
    assert sh('echo "${unset:-dflt} ${p:=set}$p"') == "dflt setset\n"
    assert sh('s=a-b-c; echo "${s/-/+} ${s//-/+} ${s:2:3}"') == "a+b-c a+b+c b-c\n"
    assert sh('r=; for x in a b c; do [ "$x" = b ] && break; r="$r$x"; done; echo $r') == "a\n"
    assert sh('r=; for x in a b c; do [ "$x" = b ] && continue; r="$r$x"; done; echo $r') == "ac\n"


def test_multiline_assignment_clipboard_and_execute():
    from applescript_tools.emulator.models.shell.minishell import MiniShell

    emu = Emulator()
    emu.clipboard = "from clipboard"
    sh = lambda cmd: MiniShell(emu).run(cmd).stdout  # noqa: E731
    assert sh("x=$(printf 'a\\nb'); echo \"$x\" | wc -l").strip() == "2"
    assert sh("pbpaste") == "from clipboard"
    sh("echo new | pbcopy")
    assert emu.clipboard == "new\n"
    from applescript_tools.emulator.models.shell.minishell import Unhandled

    with pytest.raises(Unhandled):  # its result is unknown, so the command is too
        sh("echo hi > /tmp/emu_tool; /tmp/emu_tool --flag || true")
    run = [e for e in emu.trace if e["kind"] == "execute"][0]
    assert (run["path"], run["args"], run["dropped"]) == ("/tmp/emu_tool", ["--flag"], True)


def test_background_command_succeeds_at_once():
    from applescript_tools.emulator.models.shell.minishell import MiniShell

    res = MiniShell(Emulator()).run('{ x=""; [ -n "$x" ] && echo never; } &')
    assert (res.stdout, res.exit) == ("", 0)


def test_defang():
    from applescript_tools.emulator.analysis.report import defang_text, defang_url, format_text

    assert defang_url("https://docs.example.invalid/a.txt?x=1.2") == "hxxps://docs[.]example[.]invalid/a.txt?x=1.2"
    assert defang_url("ftp://192.0.2.1/f") == "fxp://192[.]0[.]2[.]1/f"
    iocs = {"urls": ["https://docs.example.invalid/x"], "domains": ["docs.example.invalid"], "ips": ["192.0.2.1"],
            "files_written": [], "files_read": [], "files_executed": [], "apps": [], "shell_commands": []}
    text = 'curl "https://docs.example.invalid/x"; e=docs.example.invalid; ping 192.0.2.1; http://$e/'
    assert defang_text(text, iocs) == (
        'curl "hxxps://docs[.]example[.]invalid/x"; e=docs[.]example[.]invalid; ping 192[.]0[.]2[.]1; hxxp://$e/'
    )
    report = {"status": "completed", "steps": 1, "iocs": iocs, "dropped_files": [], "decoded_strings": [],
              "unanswered": [], "events": [{"seq": 1, "kind": "network", "tool": "curl", "urls": iocs["urls"],
                                            "handler": None, "source": None}]}
    default = format_text(report, verbose=1)
    assert "  hxxps://docs[.]example[.]invalid/x" in default and "curl https://docs.example.invalid/x" in default
    assert "https://" not in format_text(report, verbose=1, defang="all")
    assert "  https://docs.example.invalid/x" in format_text(report, defang="none")


# ---- brute force -----------------------------------------------------------------

_BRANCHY = '''
set u to system attribute "USER"
if u is "builder" then
    open location "https://docs.example.invalid/builder-only"
    return "builder"
end if
if (do shell script "uptime") contains "days" then
    do shell script "mkdir -p /tmp/emu_long"
else
    return "short"
end if
open location "https://docs.example.invalid/end"
'''


def test_brute_force_finds_the_deepest_path(tmp_path):
    normal = emulate(_BRANCHY, tmp_path, unknown_branch="else")
    assert normal["iocs"]["urls"] == []  # stops at `return "short"`

    runs = []
    r = emulate(_BRANCHY, tmp_path / "..", unknown_branch="else", brute_force="all", max_runs=10, runs=runs)
    # the trace is the deepest run's: its flips are its forced_branch events
    assert [e["condition"] for e in events(r, "forced_branch")] == ['if (do shell script "uptime") contains "days" then']
    assert [e["urls"] for e in events(r, "network")] == [["https://docs.example.invalid/end"]]
    # the IOCs are those of every explored path: the run's own, then the branch behind the known check
    assert r["iocs"]["urls"] == ["https://docs.example.invalid/end", "https://docs.example.invalid/builder-only"]
    assert "brute_force" not in r
    assert 1 < len(runs) <= 10
    assert [x["flips"] for x in runs if x["reported"]] == [[('if (do shell script "uptime") contains "days" then', 1)]]


def test_brute_force_unknown_only_leaves_known_checks(tmp_path):
    r = emulate(_BRANCHY, tmp_path, unknown_branch="else", brute_force="unknown", max_runs=10)
    assert r["iocs"]["urls"] == ["https://docs.example.invalid/end"]


def test_brute_force_skips_flips_that_reach_nothing_and_combines_the_others(tmp_path):
    """Three checks hide three branches, and five `if`s only skip code when
    flipped. The search spends its runs on the three: one each, then all
    three together."""
    src = "set n to 3\n"
    for i in range(5):
        src += f'if n > {i - 9} then do shell script "echo step{i}"\n'  # taken, no else: a flip runs nothing
    for name in ("a", "b", "c"):
        src += f'if n is 99 then open location "https://{name}.example.invalid/hidden"\n'
    runs = []
    r = emulate(src, tmp_path, brute_force=True, runs=runs)
    assert len(runs) == 5  # normal, three single flips, the three together
    assert len(events(r, "forced_branch")) == 3 and [x["reported"] for x in runs] == [False] * 4 + [True]
    assert set(r["iocs"]["urls"]) == {f"https://{n}.example.invalid/hidden" for n in "abc"}


def test_brute_force_flips_a_branch_that_left_early(tmp_path):
    """An `if` without `else` whose branch returns: flipping it shows what
    comes after."""
    r = emulate('''
set n to 3
if n is 3 then return "stop"
open location "https://after.example.invalid/x"
''', tmp_path, brute_force=True, runs=(runs := []))
    assert r["iocs"]["urls"] == ["https://after.example.invalid/x"]
    assert len(runs) == 2


def test_mktemp():
    from applescript_tools.emulator.models.shell.minishell import MiniShell

    emu = Emulator()
    out = MiniShell(emu).run("f=$(mktemp /tmp/.b1.XXXXX); echo data > $f; echo $f").stdout.strip()
    assert out == "/tmp/.b1.emu01" and emu.vfs.read(out).data == b"data\n"


def test_a_file_the_script_deletes_is_still_a_dropped_file(tmp_path):
    """Write a stage, run it, delete it: the stage is listed with what it
    held, once, though the loop wrote it twice. A file that was moved is
    listed where it is now."""
    import hashlib

    src = tmp_path / "cleanup.applescript"
    src.write_text('''
repeat 2 times
    do shell script "printf 'echo stage \\\\xc3\\\\xa9\\\\n' > /tmp/emu_stage.sh"
    do shell script "sh /tmp/emu_stage.sh; rm /tmp/emu_stage.sh"
end repeat
do shell script "echo kept > /tmp/emu_a.txt; mv /tmp/emu_a.txt /tmp/emu_b.txt"
do shell script "echo first > /tmp/emu_c.txt; rm /tmp/emu_c.txt; echo second > /tmp/emu_c.txt"
''')
    r = emulate_file(str(src))
    stage = "echo stage \u00e9\n".encode()
    files = [(f["path"], f.get("deleted", False), f["data"]) for f in r["dropped_files"]]
    assert files == [
        ("/tmp/emu_b.txt", False, b"kept\n"),
        ("/tmp/emu_c.txt", True, b"first\n"), ("/tmp/emu_c.txt", False, b"second\n"),
        ("/tmp/emu_stage.sh", True, stage),
    ]
    listed = r["dropped_files"][-1]
    assert len(listed["events"]) == 2  # both writes
    assert {"path": "/tmp/emu_stage.sh", "sha256": hashlib.sha256(stage).hexdigest(), "type": "text"} in r["iocs"]["dropped_sha256"]
    assert [e["size"] for e in events(r, "file_write") if e["path"] == "/tmp/emu_stage.sh"] == [len(stage)] * 2  # bytes
    assert "/tmp/emu_stage.sh  14 bytes  text  sha256 " + listed["sha256"] + "  (deleted by the script)" in format_text_for(r)
    from applescript_tools.emulator.cli import dump

    dump(r, report_json(r), str(tmp_path / "out"))
    saved = {p.name: p.read_bytes() for p in (tmp_path / "out" / "files").iterdir()}
    assert saved == {"tmp__emu_b.txt": b"kept\n", "tmp__emu_c.txt": b"second\n", "tmp__emu_c.txt.deleted": b"first\n",
                     "tmp__emu_stage.sh.deleted": stage}


def test_dropped_files_have_hashes_and_types():
    import hashlib

    from applescript_tools.emulator.analysis.report import file_type

    assert file_type(b"\xca\xfe\xba\xbe\x00\x00\x00\x02") == "Mach-O universal binary"
    assert file_type(b"#!/bin/sh\necho hi\n") == "script"
    assert file_type(b"plain words\n") == "text"
    emu = Emulator()
    emu.run(load_script_ast(str(ROOT / "demo" / "demo_runonly.scpt")))
    from applescript_tools.emulator.models.shell.minishell import MiniShell

    MiniShell(emu).run("printf 'z\\n' > /tmp/emu_h")
    r = emu.report()
    d = {x["path"]: x for x in r["dropped_files"]}["/tmp/emu_h"]
    assert d["sha256"] == hashlib.sha256(b"z\n").hexdigest() and d["type"] == "text"
    assert {"path": "/tmp/emu_h", "sha256": d["sha256"], "type": "text"} in r["iocs"]["dropped_sha256"]


# ---- interactive -----------------------------------------------------------------


def _typing(*lines):
    """An input function replaying `lines`, then Ctrl-D."""
    it = iter(lines)

    def read():
        try:
            return next(it) + "\n"
        except StopIteration:
            raise EOFError
    return read


def _interactive(tmp_path, source, *lines, kinds=("shell",), **options):
    scpt = compile_runonly(source, tmp_path)
    answers = Answers({}, interactive=True, ask_kinds=kinds, input_fn=_typing(*lines))
    return emulate_file(str(scpt), answers=answers, **options), answers


_UPTIME = f'''
set a to do shell script "echo '{_b64('m=$(uptime); echo "up:$m"')}' | base64 -d | bash"
set b to do shell script "uptime"
'''


def test_interactive_asks_the_innermost_shell_command_once(tmp_path, capsys):
    r, answers = _interactive(tmp_path, _UPTIME, "10:00")
    v = run_vars(r)
    assert (v["a"], v["b"]) == ("up:10:00", "10:00")  # the reply is reused
    assert answers.typed == [{"kind": "shell", "key": "uptime", "value": "10:00"}]
    assert "[shell] uptime" in capsys.readouterr().err
    from applescript_tools.emulator.mac.answers import template_for

    assert template_for([], answers.typed)["shell"] == [{"match": "uptime", "stdout": "10:00"}]


def test_interactive_enter_and_unknown(tmp_path):
    r, _ = _interactive(tmp_path, _UPTIME, "")  # Enter: empty output
    assert run_vars(r)["a"] == "up:"
    r, _ = _interactive(tmp_path / "..", _UPTIME, "?", "?")  # ?: stays unknown
    assert run_vars(r)["b"] == {"unknown": "«do shell script 'uptime'»"}


def test_interactive_conditions_only(tmp_path):
    src = '''
if (do shell script "uptime") contains "days" then
    set x to "then"
else
    set x to "else"
end if
'''
    r, answers = _interactive(tmp_path, src, "maybe", "f", kinds=("if",))
    assert run_vars(r)["x"] == "else"  # "maybe" is asked again; shell is not asked
    assert [t["kind"] for t in answers.typed] == ["if"]
    r, _ = _interactive(tmp_path / "..", src, "", kinds=("if",), unknown_branch="else")
    assert run_vars(r)["x"] == "else"  # Enter: the --unknown-branch side


def test_interactive_dialog_default(tmp_path):
    src = 'set r to text returned of (display dialog "Project name?" default answer "demo")\n'
    r, _ = _interactive(tmp_path, src, "", kinds=("dialog",))
    assert run_vars(r)["r"] == "demo"


def test_interactive_stop_prints_the_summary(tmp_path):
    r, _ = _interactive(tmp_path, 'set a to do shell script "uptime"\nset b to "after"\n')  # Ctrl-D at once
    assert r["status"] == "stopped: by the analyst"
    assert "b" not in run_vars(r) and r["events"][-1]["kind"] == "stop"


# ---- host-profiling defaults ---------------------------------------------------------


def _sh(emu, cmd):
    from applescript_tools.emulator.models.shell.minishell import MiniShell

    return MiniShell(emu).run(cmd).stdout


def test_recon_commands_answered_from_the_profile():
    emu = Emulator()
    assert _sh(emu, "sysctl -n hw.model") == "Mac14,2\n"
    assert _sh(emu, "sysctl hw.ncpu") == "hw.ncpu: 8\n"
    assert "Model Name: MacBook Air" in _sh(emu, "system_profiler SPHardwareDataType")
    assert "IOPlatformSerialNumber" in _sh(emu, "ioreg -rd1 -c IOPlatformExpertDevice")
    assert _sh(emu, "defaults read -g AppleLocale") == "en_US\n"
    assert _sh(emu, "ls /Applications | grep -c '.app'").strip() == "8"
    assert _sh(emu, "curl -s https://api.ipify.org") == "198.51.100.23\n"
    assert '"country": "US"' in _sh(emu, "curl -s https://ipinfo.io/json")


def test_answers_override_defaults_and_no_defaults_asks():
    emu = Emulator(answers=Answers({"shell": [{"match": "sysctl -n hw.model", "stdout": "Mac15,3"}]}))
    assert _sh(emu, "sysctl -n hw.model") == "Mac15,3\n"

    from applescript_tools.emulator.models.shell.minishell import Unhandled

    emu = Emulator(profile_defaults=False)
    with pytest.raises(Unhandled):
        _sh(emu, "sysctl -n hw.model")
    assert emu.answers.unanswered == [{"kind": "shell", "key": "sysctl -n hw.model"}]
    with pytest.raises(Unhandled):
        _sh(emu, "curl -s https://api.ipify.org")


def test_profile_answers_are_marked(tmp_path):
    r = emulate('set m to do shell script "sysctl -n hw.model"\n', tmp_path)
    shell = events(r, "shell")[0]
    assert (shell["answered_by"], shell["profile"]) == ("profile", ["sysctl -n hw.model"])


def test_interactive_shows_the_trace_so_far(tmp_path, capsys):
    src = 'set a to do shell script "echo first"\nset b to do shell script "uptime"\n'
    _interactive(tmp_path, src, "10:00")
    err = capsys.readouterr().err
    trace, prompt = err.index(" trace "), err.index("[shell] uptime")
    assert trace < err.index("do shell script 'echo first'") < prompt


def _asking(*lines, kinds=("shell",), **options):
    return Emulator(answers=Answers({}, interactive=True, ask_kinds=kinds, input_fn=_typing(*lines)), **options)


def test_interactive_profile_defaults_are_prefilled(capsys):
    emu = _asking("")  # Enter: the profile's answer
    assert _sh(emu, "sysctl -n hw.model") == "Mac14,2\n"
    assert "Enter = 'Mac14,2'" in capsys.readouterr().err

    emu = _asking("Mac15,3")  # typed: replaces it
    assert _sh(emu, "sysctl -n hw.model") == "Mac15,3\n"

    emu = _asking("")  # a long default is shown above the prompt
    assert "Model Name: MacBook Air" in _sh(emu, "system_profiler SPHardwareDataType")
    err = capsys.readouterr().err
    assert "default reply:" in err and "| Hardware:" in err

    emu = _asking()  # text tools never ask (no input left: a prompt would stop)
    assert _sh(emu, "echo aGk= | base64 -d") == "hi"


def test_interactive_ip_lookup_prefilled():
    emu = _asking("", kinds=("url",))
    assert _sh(emu, "curl -s https://api.ipify.org") == "198.51.100.23\n"
    emu = _asking("203.0.113.9", kinds=("url",))
    assert _sh(emu, "curl -s https://api.ipify.org") == "203.0.113.9"


def test_interactive_enter_keeps_the_default_exit_status(capsys):
    # pgrep's profile answer is "no match": empty output, exit 1
    emu = _asking("")
    assert _sh(emu, "pgrep -f NotRunning >/dev/null && echo found || echo none") == "none\n"
    assert "Enter = '' (exit 1)" in capsys.readouterr().err


def test_interactive_bang_reply_fails():
    from applescript_tools.emulator.mac.answers import template_for

    emu = _asking("!")  # the command fails, with no output
    assert _sh(emu, "uptime || echo failed") == "failed\n"
    assert _sh(emu, "uptime || echo again") == "again\n"  # reused, still failing
    assert template_for([], emu.answers.typed)["shell"] == [{"match": "uptime", "stdout": "", "exit": 1}]
    emu = _asking("!oops")
    assert _sh(emu, "uptime; echo status=$?") == "oops\nstatus=1\n"


def test_unknown_inside_and_reaches_the_if(tmp_path, capsys):
    src = '''
set g to do shell script "uptime"
if (g is "x") and (g is not "") then
    set r to "then"
else
    set r to "else"
end if
if false or (g contains "days") then
    set r2 to "then"
else
    set r2 to "else"
end if
set r3 to (1 = 2) and (g is "x")
'''
    r, _ = _interactive(tmp_path, src, "?", "f", "t", kinds=("shell", "if"))
    v = run_vars(r)
    assert (v["r"], v["r2"], v["r3"]) == ("else", "then", False)  # false and … is decided without g
    assert "[if] if (g is \"x\") and (g is not \"\") then" in capsys.readouterr().err


def test_known_if_is_asked_with_its_value_prefilled(tmp_path, capsys):
    src = '''
set out to {}
repeat with i from 1 to 3
    if i > 1 then
        set end of out to i
    end if
end repeat
'''
    # i=1 (false): Enter keeps it; i=2 (true): flip to else; i=3 (true): reused, no prompt
    r, answers = _interactive(tmp_path, src, "", "f", kinds=("all-conditionals",))
    assert run_vars(r)["out"] == []
    err = capsys.readouterr().err
    assert err.count("[if] if i > 1 then") == 2 and "Enter = 'f'" in err and "Enter = 't'" in err
    assert any(e["kind"] == "forced_branch" for e in r["events"])
    from applescript_tools.emulator.mac.answers import template_for

    assert template_for([], answers.typed)["conditions"] == [
        {"match": "if i > 1 then", "value": False, "known": False},
        {"match": "if i > 1 then", "value": False, "known": True},
    ]


def test_nested_source_naming_a_missing_app_is_parsed_offline(tmp_path):
    src = '''set r to run script "tell application \\"NoSuchEmuApp\\" to quit"
set ok to run script "return 6 * 7"
'''
    r = emulate(src, tmp_path)
    assert {e["answered_by"] for e in events(r, "run_script")} == {"emulated"}
    assert [e["app"] for e in events(r, "apple_event")] == ["NoSuchEmuApp"]
    assert run_vars(r)["ok"] == 42


def test_unknown_conditions_are_always_asked_when_interactive(tmp_path, capsys):
    src = '''
set g to do shell script "uptime"
if g contains "days" then
    set r to "then"
else
    set r to "else"
end if
if 1 = 1 then
    set k to "kept"
end if
'''
    # default --ask (shell): the shell prompt, then the unknown if; the known if is not asked
    r, _ = _interactive(tmp_path, src, "?", "f")
    v = run_vars(r)
    assert (v["r"], v["k"]) == ("else", "kept")
    err = capsys.readouterr().err
    assert "[if] if g contains \"days\" then" in err and "[if] if 1 = 1 then" not in err


def test_heredoc_and_osascript_stdin():
    emu = Emulator()
    out = _sh(emu, "x=world\nosascript <<EOF\nreturn \"hello $x\"\nEOF\ncat <<'EOF'\nliteral $x\nEOF\n")
    assert out == "hello world\nliteral $x\n"
    assert any(e["kind"] == "run_script" and e.get("answered_by") == "emulated" for e in emu.trace)


def test_shell_script_input(tmp_path):
    p = tmp_path / "dropper.sh"
    p.write_text('#!/bin/bash\nd=/tmp/emu_sh\nmkdir -p "$d"\necho hi > "$d/x.txt"\n'
                 'osascript -e \'do shell script "echo from applescript > /tmp/emu_sh/y.txt"\'\n')
    r = emulate_file(str(p))
    assert r["status"] == "completed"
    assert set(r["iocs"]["files_written"]) == {"/tmp/emu_sh/x.txt", "/tmp/emu_sh/y.txt"}


def test_utf16_source_without_bom(tmp_path):
    p = tmp_path / "u.applescript"
    p.write_bytes('set x to "ok"\n'.encode("utf-16-le"))
    assert emulate_file(str(p))["variables"]["globals"]["x"] == "ok"


def test_lenient_parse_skips_unreadable_lines(tmp_path):
    p = tmp_path / "l.applescript"
    p.write_text('set a to 1\nset x to (1 + \nset b to 2\n')
    r = emulate_file(str(p))
    assert r["variables"]["globals"]["b"] == 2
    assert [e for e in r["events"] if e["kind"] == "parse_skipped"][0]["count"] >= 1


def test_loops_that_only_repeat_are_cut(tmp_path):
    src = '''
repeat
    set r to display dialog "Project name?" default answer ""
    if text returned of r is "never" then exit repeat
end repeat
open location "https://docs.example.invalid/after"
set total to 0
repeat 500 times
    set total to total + 1
end repeat
'''
    r = emulate(src, tmp_path)
    assert r["status"] == "completed"
    cut = events(r, "loop_cut")
    assert len(cut) == 1 and len(events(r, "dialog")) <= 32
    assert r["iocs"]["urls"] == ["https://docs.example.invalid/after"]
    assert run_vars(r)["total"] == 500  # a loop without events runs in full


def test_deep_recursion_reaches_the_handler_limit(tmp_path):
    src = '''
on depth(n)
    if n = 0 then return 0
    return 1 + depth(n - 1)
end depth
set a to depth(150)
set b to depth(5000)
'''
    r = emulate(src, tmp_path)
    assert run_vars(r)["a"] == 150  # deeper than Python's default stack allows
    assert r["status"].startswith("stopped") and "recursion" in r["events"][-1]["reason"]


def test_copies_and_probes_count_as_reads():
    emu = Emulator()
    _sh(emu, "mkdir -p /tmp/emu_src && echo hi > /tmp/emu_src/a.txt")
    _sh(emu, "cp /tmp/emu_src/a.txt /tmp/emu_dst.txt; [ -f /tmp/emu_src/b.txt ] && echo b; ls /tmp/emu_src")
    from applescript_tools.emulator.models.shell.minishell import Unhandled

    with pytest.raises(Unhandled):
        _sh(emu, "cat /tmp/emu_src/missing.txt")
    iocs = emu.report()["iocs"]
    assert "/tmp/emu_src/a.txt" in iocs["files_read"]  # the copy's source
    assert "/tmp/emu_src/missing.txt" in iocs["files_read"]  # an attempted read
    assert iocs["paths_probed"] == ["/tmp/emu_src/b.txt", "/tmp/emu_src"]


def test_uuidgen_and_nohup():
    emu = Emulator()
    out = _sh(emu, 'u=$(uuidgen); echo "${u:0:4}"; nohup echo ran')
    first, second = out.splitlines()
    assert len(first) == 4 and second == "ran"


_COLLECT = ('d="$HOME/Documents/projects"; mkdir -p /tmp/emu_collect; '
            'if [ -d "$d" ]; then for p in $(ls "$d"); do cp "$d/$p/notes.txt" /tmp/emu_collect/; done; fi; '
            'rm -f /tmp/emu_gone.txt; [ -f /tmp/emu_gone.txt ] && echo back || echo gone')


def test_assume_files():
    emu = Emulator()
    assert _sh(emu, _COLLECT) == "gone\n"
    assert "/Users/user/Documents/projects/emulated/notes.txt" not in emu.report()["iocs"]["files_read"]

    emu = Emulator(assume_files=True)
    assert _sh(emu, _COLLECT) == "gone\n"  # a file the script deleted stays deleted
    iocs = emu.report()["iocs"]
    assert "/Users/user/Documents/projects/emulated/notes.txt" in iocs["files_read"]
    checks = [e for e in emu.trace if e["kind"] in ("file_check", "list_folder") and e.get("assumed")]
    assert {e["path"] for e in checks} == {"/Users/user/Documents/projects"}


def test_assume_files_placeholder_names():
    from applescript_tools.emulator.mac.vfs import placeholder_entry

    assert placeholder_entry("/Users/user/Library/Application Support/Google/Chrome") == "Default"
    assert placeholder_entry("/Users/user/Library/Application Support/Firefox/Profiles") == "emulated.default-release"
    assert placeholder_entry("/Users/user/Documents/projects") == "emulated"


# ---- IOC provenance ------------------------------------------------------------------


def test_ioc_provenance(tmp_path):
    src = '''
set h to do shell script "hostname"
set n to random number from 1000 to 9999
set tag to do shell script "sysctl -n hw.ncpu"
set site to do shell script "cat /tmp/emu_site.txt"
open location "https://docs.example.invalid/a"
open location "https://docs.example.invalid/q?h=" & h
open location "https://" & site & "/b"
do shell script "mkdir -p /tmp/emu_" & n & " && echo x > ~/Documents/emu_note.txt"
'''
    r = emulate(src, tmp_path, {"filesystem": {"files": {"/tmp/emu_site.txt": "answered.example.invalid"}}})
    prov = r["ioc_provenance"]
    assert prov["urls"]["https://docs.example.invalid/a"]["from"] == ["script"]
    assert prov["urls"]["https://docs.example.invalid/q?h=test-mac"]["from"] == ["profile: hostname"]
    note = prov["files_written"]["/Users/user/Documents/emu_note.txt"]
    assert (note["generic"], note["from"]) == ("~/Documents/emu_note.txt", ["script"])  # ~ is not a profile value
    mkdir = next(e["path"] for e in r["events"] if e["kind"] == "mkdir" and "/tmp/emu_" in e["path"])
    assert mkdir.startswith("/tmp/emu_")
    text = format_text_for(r)
    assert "~/Documents/emu_note.txt" in text and "profile: hostname" in text


def test_what_the_emulator_has_no_model_for_is_listed(tmp_path, capsys):
    """The report says what the script used that isn't emulated, so a report
    that looks complete isn't taken for one: shell programs, ObjC methods
    and app properties with no model, and errors the emulator raises because
    it has no rule for what the script did (`gap`). A script's own `try`
    hides those: every caught error is an event, and the likely gaps are
    listed. What is unknown only because its input was, a download, or an
    error a Mac raises too, isn't listed. The short report has a warning
    line; -v has the list."""
    from applescript_tools.cli import main

    src = tmp_path / "gaps.applescript"
    src.write_text('''
use framework "Foundation"
use scripting additions

set x to 1
try
    set (name of x) to "a"
end try
try
    error "mine" number 77
end try
try
    set y to item 5 of {1, 2}
end try
try
    set z to nope of {a:1}
end try
do shell script "sqlite3 /tmp/emu_gaps.db 'select 1'"
do shell script "sqlite3 /tmp/emu_gaps.db 'select 2'"
do shell script "curl -s https://example.invalid/a"
set s to current application's NSScreen's mainScreen()
s's frame()
tell application "Finder" to set v to id
tell application "Finder" to activate
''')
    r = emulate_file(str(src))
    caught = [(e["number"], e["gap"]) for e in r["events"] if e["kind"] == "caught_error"]
    assert r["status"] == "completed"
    assert caught == [(-10006, True), (77, False), (-1728, False), (-1728, False)]
    assert r["not_emulated"] == {
        "errors": [{"name": '"Can’t set (name of x)."', "count": 1}],
        "shell": [{"name": "sqlite3", "count": 2}],
        "objc": [{"name": "NSScreen mainScreen", "count": 1}],
        "apps": {"Finder": [{"name": "get id", "count": 1}]},
    }
    brief = format_text_for(r)
    assert "== Not emulated ==" not in brief and [ln[:60] for ln in brief.splitlines() if ln.startswith("warning: ")] == [
        "warning: not emulated: 1 shell command(s), 1 ObjC method(s), 1 Finder request(s)."[:60],
        "warning: 1 error(s) may be emulator gaps, not what a real Mac would do"[:60]]
    text = format_text_for(r, verbose=1)
    assert "warning: " not in text and "caught error -10006" in text
    section = text[text.index("== Not emulated =="):text.index("\nstatus:")]
    assert section.splitlines()[2:] == [
        "shell:", "  sqlite3  (x2)", "objc:", "  NSScreen mainScreen", "Finder:", "  get id",
        "errors that may be emulator gaps:", '  "Can’t set (name of x)."']
    assert main(["emulate", str(src), "--json"]) == 0
    printed = json.loads(capsys.readouterr().out)
    assert printed["warnings"] == r["warnings"] and len(r["warnings"]) == 2 and "not_emulated" not in printed

    src.write_text('set x to 1\nset (name of x) to "a"\n')  # nothing catches it
    r = emulate_file(str(src))
    assert r["status"] == "error" and [i["name"] for i in r["not_emulated"]["errors"]] == ['"Can’t set (name of x)."']
    src.write_text('try\n\terror "mine"\nend try\nset y to item 5 of {1, 2}\n')
    r = emulate_file(str(src))
    assert r["not_emulated"] == {} and r["warnings"] == [] and "warning" not in format_text_for(r)
    # a coercion a Mac rejects too, and running a file the script dropped, aren't gaps
    src.write_text('try\n\tset t to {a:1} as text\nend try\n'
                   'do shell script "echo echo hi > /tmp/emu_gap_tool; chmod +x /tmp/emu_gap_tool; /tmp/emu_gap_tool"\n')
    assert emulate_file(str(src))["not_emulated"] == {}


def test_finder_renames_a_file_held_as_an_alias(tmp_path):
    """`set name of anAlias to …` in a Finder tell is a rename on the fake
    disk: of a folder with what it holds, of a file, and (as an event only)
    of something the fake Mac doesn't have. Outside a tell it is an error."""
    src = tmp_path / "rename.applescript"
    src.write_text('''
set base to "/tmp/emu_rename"
do shell script "mkdir -p " & quoted form of (base & "/box") & "; echo hello > " & quoted form of (base & "/box/note.txt")
tell application "Finder"
    set d to (POSIX file (base & "/box") as alias)
    set (name of d) to "box.bak"
    set f to (POSIX file (base & "/box.bak/note.txt") as alias)
    set (name of f) to "kept.txt"
    duplicate (POSIX file (base & "/box.bak/kept.txt") as alias) to (POSIX file base as alias) replacing true
    set gone to (POSIX file (base & "/not_there") as alias)
    set (name of gone) to "still_not_there"
end tell
try
    set (name of d) to "outside"
on error e
    set outside to e
end try
''')
    r = emulate_file(str(src))
    assert r["status"] == "completed"
    assert [(f["path"], f["data"]) for f in r["dropped_files"]] == [
        ("/tmp/emu_rename/box.bak/kept.txt", b"hello\n"), ("/tmp/emu_rename/kept.txt", b"hello\n")]
    moves = [(e["src"], e["path"]) for e in r["events"] if e["kind"] == "file_copy" and e["move"]]
    assert moves == [("/tmp/emu_rename/box", "/tmp/emu_rename/box.bak"),
                     ("/tmp/emu_rename/box.bak/note.txt", "/tmp/emu_rename/box.bak/kept.txt"),
                     ("/tmp/emu_rename/not_there", "/tmp/emu_rename/still_not_there")]
    sets = [e["command"] for e in r["events"] if e["kind"] == "apple_event" and e["code"] == "coresetd"]
    assert sets[0] == 'set (name of POSIX file "/tmp/emu_rename/box") to "box.bak"' and len(sets) == 3
    assert "set" in r["variables"]["globals"]["outside"]


def format_text_for(report, verbose=0):
    from applescript_tools.emulator.analysis.report import format_text

    return format_text(report, verbose=verbose, defang="none")


def test_ioc_provenance_random_assumed_and_forced(tmp_path):
    src = '''
set n to random number from 1000 to 9999
do shell script "mkdir -p /tmp/emu_" & n & "; echo x > /tmp/emu_" & n & "/f.txt"
do shell script "for p in $(ls ~/Documents/projects); do cp ~/Documents/projects/$p/notes.txt /tmp/emu_c/; done"
if (system attribute "USER") is "builder" then
    open location "https://docs.example.invalid/builder"
end if
'''
    r = emulate(src, tmp_path, assume_files=True, brute_force="all", max_runs=6)
    prov = r["ioc_provenance"]
    written = next(v for k, v in prov["files_written"].items() if k.endswith("/f.txt"))
    assert written["generic"] == "/tmp/emu_{random}/f.txt" and written["from"] == ["emulator: random"]
    assert prov["files_read"]["/Users/user/Documents/projects/emulated/notes.txt"]["from"] == ["assumed"]
    assert prov["urls"]["https://docs.example.invalid/builder"]["from"] == ["forced"]


# ---- triage flow: next steps, report order, event handlers --------------------------------------


def test_next_steps_suggest_the_options_that_would_help(tmp_path):
    src = '''
if (do shell script "uptime") contains "days" then
    set conf to read POSIX file "/tmp/emu_missing.conf"
end if
error "stop here"
'''
    r = emulate(src, tmp_path)
    hints = "\n".join(r["next_steps"])
    assert "-k" in hints and "--brute-force" in hints and "--assume-files" in hints and "--update-answers" in hints
    # options already used aren't suggested again
    r = emulate(src, tmp_path / "..", brute_force=True, assume_files=True, keep_going=True)
    hints = "\n".join(r["next_steps"])
    assert "--brute-force" not in hints and "--assume-files" not in hints and "-k " not in hints
    text = format_text_for(r, verbose=2)
    assert text.index("== Trace ==") < text.index("== IOCs ==") < text.index("== Next steps ==")


def test_text_report_sections(tmp_path):
    """Without -v: the dropped files and the IOCs, which list every
    distinct shell command. -v adds the trace, -vv the rest."""
    src = tmp_path / "sections.applescript"
    src.write_text('''
set host to do shell script "hostname"
do shell script "echo " & host & " > /tmp/emu_sections.txt"
do shell script "echo " & host & " > /tmp/emu_sections.txt"
if (do shell script "uptime") contains "days" then open location "https://docs.example.invalid/a"
''')
    r = emulate_file(str(src))
    text = format_text_for(r)
    assert text.startswith("== Dropped files ==") and "== Trace ==" not in text
    iocs = text[text.index("== IOCs =="):]
    assert iocs.count("  echo test-mac > /tmp/emu_sections.txt") == 1 and "  uptime" in iocs
    assert iocs.index("shell_commands:") < iocs.index("urls:")  # the long ones first: the end is what's on screen
    assert "  https://docs.example.invalid/a\n" in iocs  # from the script: no origin shown
    for hidden in ("== Decoded strings ==", "== Unanswered ==", "== Next steps ==", "(origin:"):
        assert hidden not in text
    assert "(-v shows the trace; -vv also shows: " in text and "unanswered question(s)" in text
    trace = format_text_for(r, verbose=1)
    assert trace.startswith("status: ") and "== Trace ==" in trace and "do shell script 'hostname'" in trace
    assert text[text.index("== Dropped files =="):text.index("\nstatus: ")] in trace  # the files and the IOCs are the same
    # `uptime` has no model: a warning in the short report, the list with -v
    assert "\nwarning: not emulated: 1 shell command(s). " in text and "== Not emulated ==" not in text
    assert "== Not emulated ==" in trace and "\nshell:\n  uptime\n" in trace and "warning: " not in trace
    assert trace.endswith(text[text.index("(-v shows the trace; "):].replace("-v shows the trace; ", ""))
    assert "  [run]" not in trace
    everything = format_text_for(r, verbose=2)
    for shown in ("== Trace ==", "== Decoded strings ==", "== Unanswered ==", "== Next steps ==", "(origin:", "  [run]"):
        assert shown in everything
    assert "  https://docs.example.invalid/a  script" in everything and "also shows" not in everything


def test_brute_force_report_is_one_trace_and_every_paths_iocs(tmp_path):
    """The trace is the deepest run's; the IOCs and the questions are those
    of every explored path. There is no section about the runs."""
    src = tmp_path / "paths.applescript"
    src.write_text('''
if (system attribute "USER") is "builder" then
    do shell script "curl -s https://docs.example.invalid/builder-only"
    do shell script "echo built"
    return "builder"
end if
do shell script "uptime"
open location "https://docs.example.invalid/end"
''')
    runs = []
    r = emulate_file(str(src), brute_force=True, max_runs=10, runs=runs)
    command = "curl -s https://docs.example.invalid/builder-only"
    assert [x["run"] for x in runs if x["reported"]] == [2]  # the forced branch shows the most
    assert r["iocs"]["shell_commands"] == [command, "echo built", "uptime"]  # its own, then the plain run's
    assert r["iocs"]["urls"] == ["https://docs.example.invalid/builder-only", "https://docs.example.invalid/end"]
    prov = r["ioc_provenance"]
    assert prov["shell_commands"][command]["from"] == ["forced"] and "uptime" not in prov["shell_commands"]
    assert prov["urls"]["https://docs.example.invalid/builder-only"]["from"] == ["forced"]
    assert prov["urls"]["https://docs.example.invalid/end"]["from"] == ["script"]
    # the plain run's questions too, though the reported run never asked them
    assert ("shell", "uptime") in [(q["kind"], q["key"]) for q in r["unanswered"]]
    assert "brute_force" not in r
    text = format_text_for(r, verbose=1)
    trace, iocs = text[:text.index("== IOCs ==")], text[text.index("== IOCs =="):]
    assert "example.invalid/end" not in trace and "uptime" not in trace and "Brute force" not in text
    assert f"  {command}\n" in iocs and "  uptime\n" in iocs
    assert "  https://docs.example.invalid/builder-only\n" in iocs and "  https://docs.example.invalid/end\n" in iocs
    verbose = format_text_for(r, verbose=2)
    assert "Brute force" not in verbose and f"  {command}  forced" in verbose
    assert "  https://docs.example.invalid/builder-only  forced\n" in verbose
    assert "  https://docs.example.invalid/end           script\n" in verbose


def test_shell_commands_with_unknown_parts_are_listed_apart(tmp_path):
    src = tmp_path / "partial.applescript"
    src.write_text('''
set target to do shell script "curl -s https://docs.example.invalid/where"
do shell script "curl -L " & target & " -o /tmp/emu_partial.bin"
do shell script "echo done"
''')
    r = emulate_file(str(src))
    assert r["iocs"]["shell_commands"] == ["curl -s https://docs.example.invalid/where", "echo done"]
    partial = r["iocs"]["shell_commands_partial"]
    assert len(partial) == 1 and partial[0].startswith("curl -L «") and partial[0].endswith(" -o /tmp/emu_partial.bin")
    iocs = format_text_for(r)
    iocs = iocs[iocs.index("== IOCs =="):]
    assert iocs.index("shell_commands:") < iocs.index("  echo done") < iocs.index("shell_commands_partial:") < iocs.index("  curl -L «")


def test_text_report_escapes_control_characters():
    """A script's strings can hold characters a terminal obeys (an
    obfuscated literal, an escape sequence): they are printed as escapes."""
    import re

    from applescript_tools.emulator.analysis.report import format_text, printable

    assert printable("a\x84b\x1b[2Jc\rd\u202ee\tf\ng") == "a\\x84b\\x1b[2Jc\\rd\\u202ee\tf\ng"
    iocs = {"urls": [], "domains": [], "ips": [], "files_written": [], "files_read": [], "files_executed": [],
            "apps": [], "shell_commands": ["echo \x9b31m"]}
    report = {"status": "completed", "steps": 1, "iocs": iocs, "dropped_files": [], "decoded_strings": [],
              "unanswered": [{"kind": "if", "key": 'if d("\x84\x91") then'}],
              "events": [{"seq": 1, "kind": "assumption", "assumed": True, "condition": 'd("\x84\x91")',
                          "handler": None, "source": None}]}
    text = format_text(report, verbose=2)
    assert not re.search("[\x00-\x08\x0b-\x1f\x7f-\x9f]", text)
    assert 'if d("\\x84\\x91") then' in text and "echo \\x9b31m" in text


def test_defang_all_covers_the_summary(tmp_path):
    from applescript_tools.emulator.analysis.report import format_text

    r = emulate('do shell script "curl -s https://docs.example.invalid/x"', tmp_path)
    text = format_text(r, defang="all")
    assert "docs.example.invalid" not in text and "docs[.]example[.]invalid" in text


def test_what_dropped_files_hold_is_defanged_and_their_paths_are_not(tmp_path):
    from applescript_tools.emulator.analysis.report import format_text

    r = emulate('''
        do shell script "curl -s https://docs.example.invalid/x -o /tmp/docs.example.invalid.bin"
        do shell script "echo see https://docs.example.invalid/y > /tmp/note.txt"''', tmp_path)
    dropped = format_text(r).split("== IOCs ==")[0]
    assert "/tmp/docs.example.invalid.bin  «downloaded hxxps://docs[.]example[.]invalid/x»" in dropped
    assert "'see hxxps://docs[.]example[.]invalid/y" in dropped and "https://" not in dropped
    assert "«downloaded https://docs.example.invalid/x»" in format_text(r, defang="none")


def test_scripts_without_a_run_handler_emulate_their_event_handlers(tmp_path):
    src = '''
on adding folder items to this_folder after receiving these_items
    do shell script "echo added"
end adding folder items to

on idle
    do shell script "echo idle"
    return 60
end idle
'''
    r = emulate(src, tmp_path)  # compiled
    assert [e["handler"] for e in events(r, "event_handler")] == ["adding folder items to", "idle"]
    assert [e["command"] for e in events(r, "shell")] == ["echo added", "echo idle"]
    text = tmp_path / "fa.applescript"
    text.write_text(src)
    r = emulate_file(str(text))  # source text: the parser's `on adding folder items to` too
    assert [e["handler"] for e in events(r, "event_handler")] == ["adding folder items to", "idle"]


def test_files_section_old_and_new_names(tmp_path):
    emu = Emulator(answers=Answers({"files": {"/tmp/emu_a.txt": "a"},
                                    "filesystem": {"files": {"~/emu_b.txt": "b"}, "folders": ["~/emu_dir"]}}))
    assert _sh(emu, "cat /tmp/emu_a.txt ~/emu_b.txt; echo; [ -d ~/emu_dir ] && echo dir") == "ab\ndir\n"


def test_interactive_asks_downloads_by_default():
    answers = Answers({}, interactive=True, input_fn=_typing())
    assert answers.wants("shell") and answers.wants("url") and answers.wants("if")
    assert not answers.wants("dialog")


def test_cli_options():
    from applescript_tools.emulator.cli import main as cli

    with pytest.raises(SystemExit):
        cli(["x.scpt", "--unknown-branch", "else"])  # removed: --brute-force and [[conditions]] cover it
    with pytest.raises(SystemExit):
        cli(["x.scpt", "--brute-force", "unknown"])  # no mode any more: "unknown" is taken as the script


def test_run_handler_arguments(tmp_path):
    src = tmp_path / "args.applescript"
    src.write_text('''
set a to run script "on run {x, y}
return x & \\"-\\" & y
end run" with parameters {"one", "two"}
set b to run script "on run argv
return count of argv
end run" with parameters {"p", "q", "r"}
set c to do shell script "osascript -e 'on run argv' -e 'return item 2 of argv' -e 'end run' first second"
set d to do shell script "osascript -s s -e 'on run argv' -e 'return count of argv' -e 'end run'"
set e to do shell script "osascript /tmp/emu_stage.applescript x y"
set f to do shell script "printf 'on run {p, q}\\\\nreturn q\\\\nend run' | osascript - left right"
return {a, b, c, d, e, f}
''')
    answers = Answers({"filesystem": {"files": {"/tmp/emu_stage.applescript": "on run argv\nreturn item 1 of argv\nend run"}}})
    r = emulate_file(str(src), answers=answers)
    assert r["status"] == "completed"
    v = run_vars(r)
    assert (v["a"], v["b"], v["c"], v["d"], v["e"], v["f"]) == ("one-two", 3, "second", "0", "x", "right")


def test_xxd_and_rev_read_their_file_arguments():
    emu = Emulator(answers=Answers({"filesystem": {"files": {"/tmp/emu_b.bin": "AB"}}}))
    assert _sh(emu, "xxd -p /tmp/emu_b.bin") == "4142\n"
    assert _sh(emu, "xxd -p -c 256 /tmp/emu_b.bin") == "4142\n"
    assert _sh(emu, "rev /tmp/emu_b.bin") == "BA"
    from applescript_tools.emulator.models.shell.minishell import Unhandled

    with pytest.raises(Unhandled):  # a missing file: unknown, not empty
        _sh(emu, "xxd -p /tmp/emu_missing.bin")


def test_unanswered_downloads_and_shell_output_are_never_missing_value(tmp_path):
    src = tmp_path / "dl.applescript"
    src.write_text('''
use framework "Foundation"
set req to current application's NSURLRequest's requestWithURL:(current application's NSURL's URLWithString:"https://docs.example.invalid/stage")
set {body, resp, err} to current application's NSURLConnection's sendSynchronousRequest:req returningResponse:(reference) |error|:(reference)
set a to (body is missing value)
set b to (body is not missing value)
set out to do shell script "some-tool --version"
set c to (out is missing value)
return {a, b, c}
''')
    r = emulate_file(str(src))
    v = run_vars(r)
    assert (v["a"], v["b"], v["c"]) == (False, True, False)
    assert not events(r, "assumption")  # not unknown conditions: content arrived, its text is unknown
    assert {q["kind"] for q in r["unanswered"]} >= {"url", "shell"}  # still questions


def test_real_indexes_round_half_to_even(tmp_path):
    src = tmp_path / "idx.applescript"
    src.write_text('''
set n to 52 / 2
set s to "abcdefghijklmnopqrstuvwxyz"
return {character (n - 5) of s, character 2.5 of "abcd", character 2.7 of "abcd", item 3.5 of {1, 2, 3, 4}, text 2.0 thru 3.0 of "abcd"}
''')
    r = emulate_file(str(src))
    assert r["status"] == "completed" and r["result"] == ["u", "b", "c", 4, "bc"]  # as osascript gives


def test_script_object_globals_and_run(tmp_path):
    # a decoder module's shape: globals set in a script object's body, read by its handlers
    src = tmp_path / "so.applescript"
    src.write_text('''
script mainScript
    global early, late
    set early to "e"
    on h()
        return early & late
    end h
    set late to "l"
    return h()
end script
set a to run mainScript
set b to run script mainScript
return {a, b}
''')
    r = emulate_file(str(src))
    assert r["status"] == "completed" and r["result"] == ["el", "el"]


def test_base64_decode_of_invalid_text_fails_like_base64():
    emu = Emulator()
    from applescript_tools.emulator.models.shell.minishell import MiniShell

    res = MiniShell(emu).run("printf 'café' | base64 -d")
    assert (res.stdout, res.exit) == ("", 1)


def test_ioreg_key_cut_whitespace_and_xargs():
    emu = Emulator()
    serial = emu.answers.profile["serial"]
    cmd = "(ioreg -k IOPlatformSerialNumber | grep IOPlatformSerialNumber | cut -w -f5 | xargs) 2>/dev/null || true"
    assert _sh(emu, cmd) == serial + "\n"
    assert _sh(emu, "echo 'a  b c' | cut -w -f2") == "b\n"
    assert _sh(emu, "echo abcdef | cut -c2-4") == "bcd\n"  # characters: nothing between them
    assert _sh(emu, "echo ' \"x\"  y ' | xargs") == "x y\n"


# ---- a bug inside a model doesn't end the run -------------------------------------------------


def test_model_errors_are_recorded_and_the_run_goes_on(tmp_path, monkeypatch):
    from applescript_tools.emulator.models.apps.finder import Finder
    from applescript_tools.emulator.models.shell.builtins import Builtins
    from applescript_tools.emulator.models.standard_additions import StandardAdditions

    def boom(*args, **kwargs):
        raise ValueError("boom")

    monkeypatch.setattr(Builtins, "cmd_rev", boom)

    def additions_boom(self, d, p, frame):
        raise ValueError("boom")

    def finder_boom(self, d, p, seq):
        raise ValueError("boom")

    # registered like `@command(code)`
    additions_boom.apple_event = StandardAdditions.list_folder.apple_event
    finder_boom.apple_event = "coredoex"
    monkeypatch.setattr(StandardAdditions, "list_folder", additions_boom)
    monkeypatch.setattr(Finder, "exists", finder_boom)
    src = tmp_path / "bugs.applescript"
    src.write_text('''
use framework "Foundation"
set a to do shell script "echo abc | rev"
set b to list folder "/tmp"
tell application "Finder" to set c to exists POSIX file "/tmp"
set d to current application's NSString's stringWithString_("x", "one argument too many")
set e to do shell script "echo still running"
return e
''')
    r = emulate_file(str(src), strict_models=False)
    assert r["status"] == "completed" and r["result"] == "still running"
    errors = events(r, "model_error")
    assert [e["model"] for e in errors] == ["shell", "standard additions", "app", "objc"]
    assert all("boom" in e["error"] for e in errors[:3]) and "TypeError" in errors[3]["error"]
    assert {"kind": "shell", "key": "rev"} in r["unanswered"]  # the broken command is a question
    assert any("emulator bug" in hint for hint in r["next_steps"])
    assert "emulator bug in the shell model" in format_text_for(r, verbose=1)
    # the tests' default is strict: the first bug ends the run as an emulator error
    assert emulate_file(str(src))["status"] == "emulator_error"


def test_model_guards_let_emulator_signals_through(tmp_path):
    # an AppleScript error raised inside a model is not a bug: `try` still catches it
    src = tmp_path / "sig.applescript"
    src.write_text('''
try
    do shell script "false"
on error msg number n
    return n
end try
''')
    r = emulate_file(str(src), strict_models=False)
    assert r["result"] == 1 and not events(r, "model_error")


def test_unknown_input_to_a_transforming_command_is_unknown(tmp_path):
    src = tmp_path / "unk.applescript"
    src.write_text('''
set v to do shell script "some-tool --value"
set a to do shell script "printf '%s' " & quoted form of v & " | base64 --decode | tr a b"
set b to do shell script "curl -s https://docs.example.invalid/?v=" & v
return 1
''')
    r = emulate_file(str(src))
    assert r["status"] == "completed" and r["result"] == 1
    shells = events(r, "shell")
    assert "its input is unknown" in shells[1]["unhandled"]  # base64 isn't run on the placeholder
    (net,) = events(r, "network")  # the curl is still parsed for its IOCs
    assert net["partial"] and net["urls"][0].startswith("https://docs.example.invalid/?v=")
    assert r["iocs"]["domains"] == ["docs.example.invalid"]


def test_printf_escapes_are_bytes():
    emu = Emulator()
    _sh(emu, r"printf '%b' '\x46\x61\x73\x64\x00\xff\xfe' > /tmp/emu_bin; printf 'caf\xc3\xa9\n' > /tmp/emu_txt")
    assert emu.vfs.read("/tmp/emu_bin").data == b"Fasd\x00\xff\xfe"  # not re-encoded as UTF-8
    assert emu.vfs.read("/tmp/emu_txt").data == "café\n".encode()
    assert _sh(emu, r"printf 'caf\xc3\xa9'") == "café" and _sh(emu, r"echo 'a\tb\c rest'") == "a\tb"


def test_url_fragments_are_not_iocs(tmp_path):
    from applescript_tools.emulator.analysis.report import _without_fragments

    urls = ["http://www.exam", "http://www.example.invalid:8080", "https://docs.example.invalid/a",
            "https://docs.example.invalid/a/b", "https://docs.example.invalid/a?x=1"]
    assert _without_fragments(urls) == urls[1:]  # only the string still being built is dropped
    src = tmp_path / "frag.applescript"
    src.write_text('set u to "http://www.exam" & "ple.invalid:8080"\nopen location u & "/x"\n')
    r = emulate_file(str(src))
    # the half-built string is gone; the address and the address plus a path both stay
    assert sorted(r["iocs"]["urls"]) == ["http://www.example.invalid:8080", "http://www.example.invalid:8080/x"]
    # an address the script used is not a fragment of a longer one it also used
    src.write_text('open location "http://files.example.invalid/up"\n'
                   'open location "http://files.example.invalid/upload"\n')
    r = emulate_file(str(src))
    assert sorted(r["iocs"]["urls"]) == ["http://files.example.invalid/up", "http://files.example.invalid/upload"]


def test_models_use_only_the_public_emulator_interface():
    """Models reach the interpreter through public names only (the list is
    in docs/emulation-model.md), and modules don't import each other's
    private names."""
    import re

    root = ROOT / "applescript_tools" / "emulator"
    problems = []
    for path in sorted(root.rglob("*.py")):
        text = path.read_text()
        rel = str(path.relative_to(root))
        if not rel.startswith("core/"):
            problems += [f"{rel}: {m}" for m in re.findall(r"\bemu\._[a-z]\w*", text)]
        for m in re.finditer(r"^\s*from applescript_tools\.emulator\S* import (\((?:[^)#]|#[^\n]*)+\)|[^\n]+)", text, re.M):
            names = re.sub(r"#[^\n]*", "", m.group(1))
            problems += [f"{rel}: imports {name}" for name in re.findall(r"(?<![\w.])_[A-Za-z]\w*", names)]
    assert not problems, problems


def test_assume_files_folders_come_to_an_end():
    emu = Emulator(assume_files=True)
    walk = ('walk() { for e in $(ls "$1"); do if [ -d "$1/$e" ]; then walk "$1/$e"; else echo "$1/$e"; fi; done; }')
    vfs = emu.vfs
    # a default placeholder is a file; a rule's entry (Default) is a folder with one file in it
    assert vfs.list_probed("/tmp/emu_unknown") == (["emulated"], True)
    assert vfs.list_probed("/tmp/emu_unknown/emulated") == ([], False)
    assert vfs.probe("/tmp/emu_unknown/emulated", "dir") == (False, False)
    assert vfs.probe("/tmp/emu_unknown/emulated", "file") == (True, True)
    chrome = emu.home + "/Library/Application Support/Google/Chrome"
    assert vfs.list_probed(chrome) == (["Default"], True)
    assert vfs.list_probed(chrome + "/Default") == (["emulated"], True)
    assert vfs.list_probed(chrome + "/Default/emulated") == ([], False)
    del walk


def test_polling_loops_are_cut(tmp_path):
    # every pass waits and runs the same statements, though the command's text changes each time
    src = tmp_path / "poll.applescript"
    src.write_text('''
set n to 0
repeat
    set n to n + 1
    do shell script "echo tick " & n
    delay 60
end repeat
return "after " & n
''')
    r = emulate_file(str(src))
    assert r["status"] == "completed" and r["result"] == "after 6"
    assert len(events(r, "loop_cut")) == 1 and len(events(r, "shell")) == 6

    src.write_text('''
on poll(n)
    do shell script "echo tick " & n
    delay 60
    poll(n + 1)
end poll
poll(1)
return "after"
''')
    r = emulate_file(str(src))
    assert r["status"] == "completed" and r["result"] == "after"
    assert "calling itself" in events(r, "loop_cut")[0]["loop"] and len(events(r, "shell")) == 6


def test_loops_that_wait_but_do_new_things_are_not_cut(tmp_path):
    src = tmp_path / "work.applescript"
    src.write_text('''
set out to {}
repeat with i from 1 to 12
    if i mod 2 = 0 then
        do shell script "echo even " & i
    else
        set end of out to do shell script "echo odd " & i
    end if
    delay 1
end repeat
return count of out
''')
    r = emulate_file(str(src))
    assert r["result"] == 6 and len(events(r, "shell")) == 12 and not events(r, "loop_cut")


# ---- models: ObjC files and AppKit, recon commands, Standard Additions ----------------------


def test_objc_file_manager_and_appkit(tmp_path):
    src = tmp_path / "fm.applescript"
    src.write_text('''
use framework "Foundation"
use framework "AppKit"
set fm to current application's NSFileManager's defaultManager()
fm's createDirectoryAtPath:"/tmp/emu_fm" withIntermediateDirectories:true attributes:(missing value) |error|:(missing value)
fm's createFileAtPath:"/tmp/emu_fm/a.txt" |contents|:(missing value) attributes:(missing value)
fm's copyItemAtPath:"/tmp/emu_fm/a.txt" toPath:"/tmp/emu_fm/b.txt" |error|:(missing value)
fm's moveItemAtPath:"/tmp/emu_fm/b.txt" toPath:"/tmp/emu_fm/c.txt" |error|:(missing value)
set listing to (fm's contentsOfDirectoryAtPath:"/tmp/emu_fm" |error|:(missing value)) as list
fm's removeItemAtPath:"/tmp/emu_fm/a.txt" |error|:(missing value)
set gone to (fm's fileExistsAtPath:"/tmp/emu_fm/a.txt") as boolean
set kept to (fm's fileExistsAtPath:"/tmp/emu_fm/c.txt") as boolean
set pb to current application's NSPasteboard's generalPasteboard()
pb's clearContents()
pb's setString:"copied" forType:(current application's NSPasteboardTypeString)
set pasted to (pb's stringForType:(current application's NSPasteboardTypeString)) as text
set ws to current application's NSWorkspace's sharedWorkspace()
ws's openURL:(current application's NSURL's URLWithString:"https://docs.example.invalid/help")
ws's launchApplication:"Notes"
return {listing, gone, kept, pasted}
''')
    r = emulate_file(str(src))
    assert r["status"] == "completed", events(r, "emulator_error")
    assert r["result"] == [["a.txt", "c.txt"], False, True, "copied"]
    assert "https://docs.example.invalid/help" in r["iocs"]["urls"]
    assert {"/tmp/emu_fm/a.txt", "/tmp/emu_fm/c.txt"} <= set(r["iocs"]["files_written"])
    assert "Notes" in r["iocs"]["apps"]


def test_recon_commands_cover_the_profile():
    emu = Emulator()
    p = emu.answers.profile
    assert _sh(emu, "sysctl -n hw.model hw.ncpu") == f"{p['hw_model']}\n{p['cpu_cores']}\n"
    assert _sh(emu, "sysctl kern.hv_vmm_present") == "kern.hv_vmm_present: 0\n"
    assert p["serial"] in _sh(emu, "ioreg -c IOPlatformExpertDevice -d 2")
    assert p["model_name"] in _sh(emu, "system_profiler SPHardwareDataType")
    assert _sh(emu, "defaults read -g AppleLocale") == p["locale"] + "\n"
    assert "enabled" in _sh(emu, "csrutil status") and "enabled" in _sh(emu, "spctl --status")
    assert p["user"] in _sh(emu, "dscl . -list /Users") and p["user"] in _sh(emu, "who")
    assert p["ip"] in _sh(emu, "ifconfig en0") and "Wi-Fi" in _sh(emu, "networksetup -listallhardwareports")
    assert _sh(emu, "df -h /").splitlines()[1].endswith("/")
    assert _sh(emu, "id -un") == p["user"] + "\n" and _sh(emu, "uname -m") == p["arch"] + "\n"
    assert _sh(emu, "scutil --get ComputerName") == p["computer_name"] + "\n"
    assert _sh(emu, "sw_vers -productVersion") == p["os_version"] + "\n"
    assert _sh(emu, "ls /Applications | grep -c app") == f"{len(p['applications'])}\n"


def test_standard_additions_values(tmp_path):
    src = tmp_path / "sa.applescript"
    src.write_text('''
set the clipboard to "clip"
set c to the clipboard
set info to system info
set a to ASCII character 65
set n to ASCII number "A"
set o to offset of "lo" in "hello"
set r to {round 2.5, round 2.4 rounding up, round -2.7 rounding toward zero}
set f to open for access POSIX file "/tmp/emu_sa.txt" with write permission
write "one" to f
write "two" to f
close access f
set t to read POSIX file "/tmp/emu_sa.txt"
set e to get eof POSIX file "/tmp/emu_sa.txt"
set d to (path to desktop folder from user domain) as text
set chosen to choose from list {"x", "y"} with prompt "Pick one" default items {"y"}
return {c, short user name of info, a, n, o, r, t, e, d, chosen}
''')
    r = emulate_file(str(src))
    assert r["status"] == "completed", events(r, "uncaught_error")
    c, user, a, n, o, rounds, t, e, d, chosen = r["result"]
    assert (c, user, a, n, o) == ("clip", "user", "A", 65, 4)
    assert rounds == [2, 3, -2] and (t, e) == ("onetwo", 6)
    assert d == "Macintosh HD:Users:user:Desktop:" and chosen == ["y"]


def test_objc_foundation_strings_and_collections(tmp_path):
    src = tmp_path / "fnd.applescript"
    src.write_text('''
use framework "Foundation"
set s to current application's NSString's stringWithString:"  Hello World.txt  "
set t to s's stringByTrimmingCharactersInSet:(current application's NSCharacterSet's whitespaceCharacterSet())
set p to (current application's NSString's stringWithString:"/tmp/emu")'s stringByAppendingPathComponent:(t as text)
set parts to (t's componentsSeparatedByString:" ") as list
set arr to current application's NSMutableArray's array()
arr's addObject:"b"
arr's addObject:"a"
set sorted to (arr's sortedArrayUsingSelector:"compare:") as list
set joined to (arr's componentsJoinedByString:"-") as text
set d to current application's NSMutableDictionary's dictionary()
d's setObject:"v" forKey:"k"
set enc to ((t's dataUsingEncoding:4)'s base64EncodedStringWithOptions:0) as text
set dec to (current application's NSString's alloc()'s initWithData:(current application's NSData's alloc()'s initWithBase64EncodedString:enc options:0) encoding:4) as text
return {t as text, (t's |length|()) as integer, (t's uppercaseString()) as text, (t's lowercaseString()) as text, ¬
	(t's hasPrefix:"Hello") as boolean, (t's hasSuffix:".doc") as boolean, (t's containsString:"World") as boolean, ¬
	(t's substringFromIndex:6) as text, (t's substringToIndex:5) as text, ¬
	(t's stringByReplacingOccurrencesOfString:"World" withString:"There") as text, ¬
	p as text, (p's lastPathComponent()) as text, (p's pathExtension()) as text, (p's stringByDeletingLastPathComponent()) as text, ¬
	parts, sorted, joined, (arr's |count|()) as integer, (arr's objectAtIndex:1) as text, ¬
	(d's objectForKey:"k") as text, (d's allKeys()) as list, (d's |count|()) as integer, dec, ¬
	((current application's NSString's stringWithString:"42")'s integerValue()) as integer}
''')
    r = emulate_file(str(src))
    assert r["status"] == "completed", events(r, "emulator_error") + events(r, "uncaught_error")
    assert not getattr(r, "skipped", None) and not events(r, "model_error")
    assert r["result"] == [
        "Hello World.txt", 15, "HELLO WORLD.TXT", "hello world.txt", True, False, True,
        "World.txt", "Hello", "Hello There.txt",
        "/tmp/emu/Hello World.txt", "Hello World.txt", "txt", "/tmp/emu",
        ["Hello", "World.txt"], ["a", "b"], "b-a", 2, "a", "v", ["k"], 1, "Hello World.txt", 42,
    ]


def test_objc_base64_of_text_that_is_unknown_or_not_base64(tmp_path):
    """Decoding a download nothing answered gives data that is unknown, not
    `missing value`: the script goes on. Text that isn't base64
    is `missing value`, unless the option says to skip such characters."""
    src = tmp_path / "b64.applescript"
    src.write_text('''
use framework "Foundation"
set NSData to current application's NSData
set skipUnknown to current application's NSDataBase64DecodingIgnoreUnknownCharacters
set u to current application's NSURL's URLWithString:"https://docs.example.invalid/blob"
set body to (current application's NSString's stringWithContentsOfURL:u encoding:4 |error|:(missing value)) as text
set d to NSData's alloc()'s initWithBase64EncodedString:(current application's NSString's stringWithString:body) options:skipUnknown
set missed to d is missing value
set skipped to (current application's NSString's alloc()'s initWithData:(NSData's alloc()'s initWithBase64EncodedString:"aG•k=" options:skipUnknown) encoding:4) as text
set bad to (NSData's alloc()'s initWithBase64EncodedString:"aG•k=" options:0) is missing value
return {missed, skipped, bad}
''')
    r = emulate_file(str(src))
    assert r["status"] == "completed", events(r, "emulator_error") + events(r, "uncaught_error")
    assert not events(r, "model_error")
    assert r["result"] == [False, "hi", True]


def test_guessed_exit_keeps_a_fallback_loop_going(tmp_path):
    """`if «unknown» then exit repeat` in a loop over a list: the other items'
    actions still show. A retry loop, whose passes repeat, ends on its second."""
    r = emulate('''
set got to ""
repeat with u in {"https://a.example.invalid/x", "https://b.example.invalid/x", "https://c.example.invalid/x"}
	set got to do shell script "curl -s " & u
	if got is not "" then exit repeat
end repeat
repeat 10 times
	set got to do shell script "curl -s https://retry.example.invalid/y"
	if got is not "" then exit repeat
end repeat
repeat with n in {1, 2, 3}
	if (n as integer) is 2 then exit repeat
	do shell script "echo " & n
end repeat
''', tmp_path)
    assert r["status"] == "completed"
    urls = set(r["iocs"]["urls"])
    assert {f"https://{h}.example.invalid/x" for h in "abc"} <= urls
    cmds = [e["command"] for e in events(r, "shell")]
    assert sum("retry.example.invalid" in c for c in cmds) == 2
    assert [c for c in cmds if c.startswith("echo")] == ["echo 1"]  # a known condition still exits


def test_unknown_guard_that_only_raises_is_not_taken(tmp_path):
    """`if «unknown» then error …` would end the path on a guess: the script
    carries on. A branch that does more than raise is still taken."""
    r = emulate('''
set reply to do shell script "curl -s https://c2.example.invalid/config"
if reply is "no" then error "not configured"
if reply is "" then
	error "empty" number 5
else
	do shell script "echo configured"
end if
if reply is "x" then
	do shell script "echo taken"
	error "after work"
end if
do shell script "echo never"
''', tmp_path)
    cmds = [e["command"] for e in events(r, "shell")]
    assert cmds[1:] == ["echo configured", "echo taken"]
    assert r["status"] == "error" and "after work" in events(r, "uncaught_error")[0]["message"]
    assert [e["assumed"].split()[0] for e in events(r, "assumption")] == ["false", "false", "true"]


def test_polling_loop_entered_again_is_cut_at_once(tmp_path):
    """A supervisor loop restarts the handler that polls: the inner loop is
    cut after 5 repeating passes, then on its first pass each time."""
    r = emulate('''
on poll()
	repeat
		do shell script "curl -s https://c2.example.invalid/task?t=" & (random number from 100000 to 999999)
		delay 30
	end repeat
end poll
repeat
	poll()
	delay 1
end repeat
''', tmp_path)
    assert r["status"] == "completed"
    notes = [e["note"] for e in events(r, "loop_cut")]
    assert notes[0].startswith("5 passes") and "entered again" in notes[1]
    assert len(events(r, "shell")) < 20


def test_text_classes_are_one_class_and_frontmost_application(tmp_path):
    r = emulate('''
set v to "abc"
return {class of v is string, class of v is not string, string is text, class of 1 is string, ¬
	(path to frontmost application) as text}
''', tmp_path)
    assert r["result"] == [True, False, True, False, "Macintosh HD:Applications:Safari.app:"]


def test_brute_force_flips_an_if_that_sets_what_a_loop_tests(tmp_path):
    """Loops aren't flipped, so an `if` that sets the variable a loop tests
    is the way into the loop, though flipping it runs nothing itself."""
    r = emulate('''
set n to 3
set keepGoing to true
if n is 3 then set keepGoing to false
repeat while keepGoing
	open location "https://loop.example.invalid/body"
	set keepGoing to false
end repeat
''', tmp_path, brute_force=True)
    assert r["iocs"]["urls"] == ["https://loop.example.invalid/body"]
    assert [(e["condition"], e["occurrence"]) for e in events(r, "forced_branch")] == [("if n is 3 then", 1)]


def test_unknown_guard_in_a_try_is_not_taken(tmp_path):
    """The guard rule holds in a `try` too, whatever its `on error` block
    does: the rest of the `try` runs. --brute-force reaches the block."""
    src = '''
set reply to do shell script "curl -s https://c2.example.invalid/config"
try
	if reply is "" then error "missing"
	do shell script "echo configured"
on error
	open location "https://fallback.example.invalid/"
end try
'''
    r = emulate(src, tmp_path)
    assert [e["command"] for e in events(r, "shell")][1:] == ["echo configured"]
    assert "https://fallback.example.invalid/" not in r["iocs"]["urls"]
    r = emulate(src, tmp_path, brute_force=True)
    assert "https://fallback.example.invalid/" in r["iocs"]["urls"]


def test_objc_array_passed_to_a_method_is_the_same_object(tmp_path):
    src = tmp_path / "arr.applescript"
    src.write_text('''
use framework "Foundation"
set arr to current application's NSMutableArray's array()
set d to current application's NSMutableDictionary's dictionary()
d's setObject:arr forKey:"k"
arr's addObject:"x"
return {count of ((d's objectForKey:"k") as list), arr as list}
''')
    assert emulate_file(str(src))["result"] == [1, ["x"]]


def test_tables_keyed_by_node_id_keep_the_node(tmp_path):
    """A nested stage's AST can be freed, and Python gives its nodes' ids
    to others: a table keyed by id holds the node."""
    emu = Emulator(branch_mode="all")
    src = tmp_path / "stage.applescript"
    src.write_text('''
set stage to "repeat
	do shell script \\"echo poll\\"
	delay 5
end repeat
if 1 is 1 then return 2"
run script stage
''')
    emu.run(load_script_ast(str(src)))
    assert emu._cut_loops and all(id(loop) == key for key, (loop, _) in emu._cut_loops.items())
    assert emu.covered and all(id(block) == key for key, block in emu.covered.items())


def test_brute_force_loop_rule_is_for_the_same_variable(tmp_path):
    """An `if` that sets a handler's own `i` isn't the way into a loop that
    reads another handler's `i`: its flip runs nothing, and isn't tried."""
    r = emulate('''
on bump(n)
	set i to n
	if i < 5 then set i to i + 1
	return i
end bump

on countdown(n)
	set i to n
	repeat while i > 0
		set i to i - 1
	end repeat
end countdown

bump(1)
countdown(0)
''', tmp_path, brute_force=True, runs=(runs := []))
    assert len(runs) == 1


def test_brute_force_loop_rule_is_for_a_loop_that_did_not_run(tmp_path):
    """The loop ran its body: there is no way in to find, and the `if`
    that set its list is not flipped for it."""
    r = emulate('''
set found to {}
if 1 is 1 then set found to {"a"}
repeat with x in found
	do shell script "echo " & x
end repeat
''', tmp_path, brute_force=True, runs=(runs := []))
    assert len(runs) == 1


def test_a_nested_stage_is_parsed_once_for_all_runs(tmp_path):
    """Runs that share `stages` run the same nodes of a nested stage: the
    branches one run covered are covered for the next, and one AST is kept.
    Nothing is kept on the nodes themselves."""
    src = tmp_path / "stage.applescript"
    src.write_text('''
set stage to "set n to 2
if n is 2 then set n to 1
repeat n times
	do shell script \\"echo stage\\"
end repeat"
run script stage
run script stage
''')
    script, stages, runs = load_script_ast(str(src)), {}, []
    for _ in range(2):
        runs.append(Emulator(branch_mode="all", stages=stages))
        runs[-1].run(script)
    assert len(stages) == 1 and len(runs[0].covered) == 1
    assert set(runs[0].covered) == set(runs[1].covered)
    (stage, _), = stages.values()
    assert all(set(vars(s)) <= set(s.__dataclass_fields__) for s in stage.body)


def test_a_nested_stage_that_cannot_be_read_is_remembered():
    """It isn't read again at its next occurrence, or in the next run."""
    stages, calls = {}, []

    def build(key):
        calls.append(key)
        raise ValueError("unreadable")

    for _ in range(2):
        with pytest.raises(ValueError, match="unreadable"):
            Emulator(stages=stages)._stage(b"Fasd?", build)
    assert calls == [b"Fasd?"]


def test_brute_force_abrupt_is_the_branch_leaving_not_the_run_stopping(tmp_path):
    """A run that ends on the step budget inside an `if` didn't leave that
    branch early: flipping the `if` wouldn't show what comes after."""
    src = tmp_path / "steps.applescript"
    src.write_text('if 1 is 1 then\n\trepeat\n\t\tset x to 1\n\tend repeat\nend if\n')
    emu = Emulator(branch_mode="all", max_steps=200)
    emu.run(load_script_ast(str(src)))
    assert emu.report()["status"] != "completed" and not emu.decisions[0].get("abrupt")
    src.write_text('if 1 is 1 then return 1\n')
    emu = Emulator(branch_mode="all")
    emu.run(load_script_ast(str(src)))
    assert emu.decisions[0].get("abrupt")


def test_brute_force_loop_rule_follows_a_variable_set_from_a_script_object(tmp_path):
    """The `if` is in a script object's handler and sets a variable of the
    handler that defines the object, whose loop then doesn't run."""
    src = tmp_path / "closure.applescript"
    src.write_text('''
on work()
	set n to 3
	script helper
		on setup(flag)
			if flag then set n to 0
		end setup
	end script
	helper's setup(true)
	repeat n times
		do shell script "echo pass"
	end repeat
end work

work()
''')
    emu = Emulator(branch_mode="all")
    emu.run(load_script_ast(str(src)))
    assert not [e for e in emu.trace if e["kind"] == "shell"]
    assert [d.get("feeds_loop") for d in emu.decisions] == [True]


def test_on_error_the_message(tmp_path):
    r = emulate('''
try
	error "boom" number 7
on error the errMsg number the errNum
	return {errMsg, errNum}
end try
''', tmp_path)
    assert r["result"] == ["boom", 7]


# ---- regression tests for review findings -----------------------------------


def test_shell_arithmetic_expansion():
    """$(( )) must be expanded, not left as literal text (bug: URLs built
    with arithmetic lost from IOCs)."""
    from applescript_tools.emulator.models.shell.minishell import MiniShell

    sh = lambda cmd: MiniShell(Emulator()).run(cmd).stdout  # noqa: E731
    assert sh("echo $((3+4))") == "7\n"
    assert sh("echo $((10 - 3 * 2))") == "4\n"
    assert sh("echo $((100 / 10))") == "10\n"
    assert sh("echo $((7 % 3))") == "1\n"
    assert sh("x=5; echo $((x + 1))") == "6\n"
    assert sh("echo $((2 * (3 + 4)))") == "14\n"
    # embedded in a larger string (URL construction)
    assert sh("p=$((8080 + 1)); echo http://example.invalid:$p/") == "http://example.invalid:8081/\n"


def test_month_weekday_as_number(tmp_path):
    """month/weekday constants must coerce to their 1-based index."""
    r = emulate('''
set d to date "Monday, January 1, 2024 at 12:00:00 AM"
set m to (month of d) as integer
set w to (weekday of d) as integer
return {m, w}
''', tmp_path)
    assert r["result"] == [1, 2]  # January=1, Monday=2 (Sunday=1)


def test_date_coercion_not_indexed(tmp_path):
    """date "..." must coerce to a date, not error with GET_INDEXED."""
    r = emulate('''
set d to date "January 1, 2024"
set y to year of d
return y
''', tmp_path)
    assert r["result"] == 2024


def test_defang_host_idempotent():
    """defang_host must not double-defang: a[.]example stays a[.]example."""
    from applescript_tools.emulator.analysis.report import defang_host

    assert defang_host("example.invalid") == "example[.]invalid"
    assert defang_host("example[.]invalid") == "example[.]invalid"
    assert defang_host("1[.]2[.]3[.]4") == "1[.]2[.]3[.]4"
    assert defang_host("1.2.3.4") == "1[.]2[.]3[.]4"
