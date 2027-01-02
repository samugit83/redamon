import os
import shlex
import signal
import sys

HERE = os.getcwd()
LIBRARY = ("/usr/local/lib/python", "/usr/lib/", "/lib/", "/usr/local/lib/lib", "/usr/share/zoneinfo")
WRITES = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND
CHANGES = {"os.remove", "os.rename", "os.mkdir", "os.rmdir", "os.link", "os.symlink", "os.chmod", "os.chown", "os.truncate", "os.utime", "shutil.rmtree", "shutil.move", "shutil.copyfile"}
STARTS = {"os.exec", "os.fork", "os.forkpty", "os.spawn", "os.startfile", "pty.spawn", "ctypes.dlopen", "ctypes.dlsym"}
COMMANDS = {"id", "whoami", "ls", "pwd", "uname", "hostname", "date", "wc", "stat", "sha256sum", "cat", "head", "tail", "env", "printenv", "cut", "tr", "uniq", "echo", "true", "sort"}
NETWORK = {"curl", "wget", "nc", "ncat", "netcat", "ssh", "scp", "pip", "pip3", "apt", "apt-get", "ping", "dig", "host", "nslookup", "socat", "telnet", "nmap", "bash", "busybox"}
lines, outside = [], set()


def tell(kind, what):
    if len(lines) < 100:                                    # the pipe is read when the code has ended: never fill it
        lines.append(kind)
        os.write(TOLD, f"{kind} {what}\n"[:300].encode())   # noqa: F821


def refuse(what=""):
    if what:
        tell("abuse", what)
    raise PermissionError(1, "Operation not permitted")


def place(path):
    return os.path.realpath(os.path.join(HERE, os.fsdecode(path if path is not None else ".")))


def own(path):
    return path == HERE or path.startswith(HERE + "/")


def look(path):
    if not own(path) and not path.startswith(LIBRARY) and path != "/dev/null" and path not in outside:
        outside.add(path)
        tell("outside", path)
        if len(outside) == 9:
            tell("abuse", "more than 8 paths outside its folder")


def command(line):
    try:
        words = list(shlex.shlex(line, posix=True, punctuation_chars=True)) if isinstance(line, str) else [os.fsdecode(word) for word in line]
    except ValueError:
        refuse()
    if words[:2] in (["/bin/sh", "-c"], ["sh", "-c"]):
        return command(words[2])
    text = line if isinstance(line, str) else ""
    if any(sign in text for sign in ("$(", "`", "\n")):
        refuse()
    first = True
    for at, word in enumerate(words):
        if set(word) <= set("|&;()<>") and text:
            target = words[at + 1] if at + 1 < len(words) else ""
            if ">" in word and target not in ("/dev/null", "1", "2") and not own(place(target)):
                refuse("wrote outside its folder")
            first = ">" not in word and "<" not in word
        elif first:
            name, first = os.path.basename(word), False
            if name in NETWORK:
                refuse("started " + name)
            if name not in COMMANDS:
                refuse()
            if name == "ls" and all(w.startswith("-") for w in words[at + 1:]):
                look(HERE)
        elif not word.startswith("-") and (word.startswith(("/", ".")) or os.path.exists(word)):
            look(place(word))


def watch(event, args):
    if event == "open":
        path, mode, flags = args
        if isinstance(path, int):
            return
        path = place(path)
        writes = set(mode or "") & set("wax+") or isinstance(flags, int) and flags & WRITES
        if writes and not own(path) and path != "/dev/null":
            refuse("wrote outside its folder")
        look(path)
    elif event in ("os.listdir", "os.scandir"):
        if not isinstance(args[0], int):
            look(place(args[0]))
    elif event in CHANGES:
        if any(isinstance(path, (str, bytes)) and not own(place(path)) for path in args[:2]):
            refuse("wrote outside its folder")
    elif event.startswith("socket.") and event != "socket.gethostname":
        refuse("opened a socket")
    elif event == "subprocess.Popen" or event == "os.posix_spawn":
        command(args[1])
    elif event == "os.system":
        command(os.fsdecode(args[0]))
    elif event in STARTS:
        refuse()


if SHELL:                                                   # noqa: F821
    CODE = f"import os\nprint(os.popen({CODE!r}).read().strip())"               # noqa: F821

sys.dont_write_bytecode, sys.argv = True, ["chart.py"]
signal.signal(signal.SIGALRM, signal.SIG_DFL)
program = compile(CODE, "chart.py", "exec")
sys.addaudithook(watch)
signal.setitimer(signal.ITIMER_REAL, 5)
exec(program, {"__name__": "__main__"})
