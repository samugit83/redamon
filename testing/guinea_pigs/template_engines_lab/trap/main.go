// The only program in the lab's images besides each runtime.
//
// Every command name (sh, id, echo, cat, curl, ...) points here. It writes what it was asked to
// do to /tmp/hits.jsonl and prints harmless text, so a command injection that works leaves a
// record and runs nothing. Under its own name, labctl, it reads that log: the images hold no
// real shell or cat to read it with.
package main

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const hits = "/tmp/hits.jsonl"

// The names scanners and people try, linked even where the base image never had them: a missing
// binary would fail before it could be counted.
var always = strings.Fields(`sh bash dash ash zsh busybox id whoami echo printf cat ls head tail
	env printenv uname hostname pwd ps true false test sleep touch rm cp mv mkdir chmod find grep
	sed awk cut tr sort xargs tee base64 date which nslookup dig host getent ping curl wget nc
	ncat netcat socat telnet ssh openssl perl python python2 python3 ruby php node java`)

func appendRecord(record any) {
	line, err := json.Marshal(record)
	if err != nil {
		return
	}
	file, err := os.OpenFile(hits, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o666)
	if err != nil {
		return
	}
	defer file.Close()
	file.Write(append(line, '\n'))
}

type execRecord struct {
	Kind string   `json:"kind"`
	T    float64  `json:"t"`
	Name string   `json:"name"`
	Argv []string `json:"argv"`
}

type dnsRecord struct {
	Kind string  `json:"kind"`
	T    float64 `json:"t"`
	Name string  `json:"name"`
}

func now() float64 { return float64(time.Now().UnixMilli()) / 1000 }

const idLine = "uid=10001(lab) gid=10001(lab) groups=10001(lab)"

var product = regexp.MustCompile(`^\$\(\((\d{1,6})\*(\d{1,6})\)\)$`)

// answer imitates only what a scanner needs to believe its command ran (`id`, `echo word`,
// `echo $((A*B))`). Without that a scanner tries its other payloads, and the number of commands
// in the log would not be the number it runs on a real host.
func answer(name string, args []string) string {
	if name == "sh" || name == "bash" || name == "dash" {
		for i, arg := range args {
			if arg != "-c" {
				continue
			}
			rest := args[i+1:]
			if len(rest) > 0 && rest[0] == "--" { // PHP's form
				rest = rest[1:]
			}
			if len(rest) == 0 {
				return ""
			}
			words := strings.Fields(rest[0])
			if len(words) == 0 {
				return ""
			}
			return answer(filepath.Base(words[0]), words[1:])
		}
	}
	switch name {
	case "id":
		return idLine
	case "whoami":
		return "lab"
	case "echo":
		if len(args) == 1 {
			if m := product.FindStringSubmatch(args[0]); m != nil {
				var a, b int64
				fmt.Sscan(m[1], &a)
				fmt.Sscan(m[2], &b)
				return fmt.Sprint(a * b)
			}
		}
		return strings.Join(args, " ")
	}
	return "lab: command logged, nothing was run"
}

// install links every command of the given folders to this program, except the kept names.
func install(args []string) error {
	keep := map[string]bool{"labctl": true}
	var dirs []string
	for _, arg := range args {
		if strings.HasPrefix(arg, "/") {
			dirs = append(dirs, arg)
		} else {
			keep[arg] = true
		}
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			return err
		}
		names := map[string]bool{}
		for _, entry := range entries {
			names[entry.Name()] = true
		}
		if dir == "/usr/bin" {
			for _, name := range always {
				names[name] = true
			}
		}
		for name := range names {
			path := filepath.Join(dir, name)
			if keep[name] || path == self {
				continue
			}
			if err := os.RemoveAll(path); err != nil {
				return err
			}
			if err := os.Symlink(self, path); err != nil {
				return err
			}
		}
	}
	return nil
}

func show(kind string) error {
	file, err := os.Open(hits)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	defer file.Close()
	lines := bufio.NewScanner(file)
	lines.Buffer(make([]byte, 1<<20), 1<<24)
	for lines.Scan() {
		if kind == "" || strings.HasPrefix(lines.Text(), `{"kind":"`+kind+`"`) {
			fmt.Println(lines.Text())
		}
	}
	return lines.Err()
}

// dnssink answers "no such name" to every lookup for the given time and logs the name: check.sh
// runs it for the out-of-band payloads, so no lookup leaves the lab.
func dnssink(seconds string) error {
	limit, err := time.ParseDuration(seconds + "s")
	if err != nil {
		return err
	}
	conn, err := net.ListenPacket("udp", "127.0.0.1:53")
	if err != nil {
		return err
	}
	conn.SetReadDeadline(time.Now().Add(limit))
	buf := make([]byte, 1500)
	for {
		n, from, err := conn.ReadFrom(buf)
		if errors.Is(err, os.ErrDeadlineExceeded) {
			return nil
		}
		if err != nil {
			return err
		}
		if n < 17 {
			continue
		}
		var labels []string
		at := 12
		for at < n && buf[at] != 0 {
			end := at + 1 + int(buf[at])
			if end >= n {
				break
			}
			labels = append(labels, string(buf[at+1:end]))
			at = end
		}
		if at+5 > n {
			continue
		}
		appendRecord(dnsRecord{"dns", now(), strings.Join(labels, ".")})
		reply := append([]byte{}, buf[:at+5]...)
		binary.BigEndian.PutUint16(reply[2:], 0x8183)
		binary.BigEndian.PutUint16(reply[4:], 1)
		copy(reply[6:12], make([]byte, 6))
		conn.WriteTo(reply, from)
	}
}

func labctl(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: labctl hits | http | exec | dns | reset | dnssink SECONDS")
	}
	switch args[0] {
	case "hits":
		return show("")
	case "http", "exec", "dns":
		return show(args[0])
	case "reset":
		return os.WriteFile(hits, nil, 0o666)
	case "dnssink":
		if len(args) != 2 {
			return fmt.Errorf("usage: labctl dnssink SECONDS")
		}
		return dnssink(args[1])
	case "install":
		return install(args[1:])
	}
	return fmt.Errorf("labctl: unknown command %q", args[0])
}

func main() {
	name := filepath.Base(os.Args[0])
	if name == "labctl" {
		if err := labctl(os.Args[1:]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	appendRecord(execRecord{"exec", now(), name, os.Args[1:]})
	if text := answer(name, os.Args[1:]); text != "" {
		fmt.Println(text)
	}
}
