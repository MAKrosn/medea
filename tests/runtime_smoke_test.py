"""Exercise the real CLI with a private synthetic socket, never Wi-Fi hardware."""
import fcntl
import json
import os
import pty
import re
import select
import signal
import struct
import subprocess
import sys
import tempfile
import termios
import time
from pathlib import Path


CLEAR = "\x1b[3J\x1b[2J\x1b[H"
AP = "02:00:00:00:00:01"
CLIENT = "02:00:00:00:01:01"
AP_ID = "AgAAAAAB"
CLIENT_ID = "AgAAAAEB"
ID_TOKEN = r"[A-Za-z0-9+/]{8}"


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def check_identity_ids(screens):
    identities = {}
    appearances = {AP: 0, CLIENT: 0}
    for screen in screens:
        tables = screen.split("Recent frames:", 1)[0]
        tables = tables.split("Unparsed captures:", 1)[0].split("Networks:", 1)[-1]
        for mac in (AP, CLIENT):
            matches = list(re.finditer(re.escape(mac), tables))
            appearances[mac] += bool(matches)
            for match in matches:
                bracket = re.match(r" \[(" + ID_TOKEN + r")\]", tables[match.end():])
                require(bracket is not None,
                        "every device and access point MAC must be followed by its bracketed ID")
                identity = bracket.group(1)
                require(identities.setdefault(mac, identity) == identity,
                        "one MAC must retain its ID across tables and refreshes")
    require(all(count >= 2 for count in appearances.values()),
            "both identities must appear in repeated statistics refreshes")
    require(len(set(identities.values())) == 2,
            "client and access point must have distinct IDs")
    return identities


def check_output(output, frames, header_only=False):
    require(output.startswith(CLEAR), "first statistics refresh must clear the terminal")
    screens = output.split(CLEAR)[1:]
    require(len(screens) >= 2, "expected repeated statistics refreshes")
    identities = check_identity_ids(screens)
    require("Communications:" in screens[-1], "communication table missing from final screen")
    table = screens[-1].split("Communications:", 1)[1].split("Unparsed captures:", 1)[0]
    pairs = [line for line in table.splitlines() if AP in line and CLIENT in line]
    require(len(pairs) == 1, "bidirectional AP/client exchange must occupy one communication row")
    require(re.search(r"\blab\s+-\s+1\s+1\s+", pairs[0]) is not None,
            "communication row must contain one uplink and one downlink frame: " + pairs[0])
    devices = screens[-1].split("Devices:", 1)[1].split("Communications:", 1)[0]
    device_rows = [line for line in devices.splitlines() if AP in line or CLIENT in line]
    require(len(device_rows) == 2 and any(line.startswith(AP) for line in device_rows)
            and any(line.startswith(CLIENT) for line in device_rows),
            "both observed unicast endpoints must appear once in the Devices table")
    require("Frame types: Mgmt 1 Ctrl 0 Data 2 Ext 0 ? 0" in screens[-1],
            "the real CLI must count all three received frame types")
    if header_only:
        require("2 header-only" in screens[-1],
                "missing data payloads must recover two complete MAC headers")
        recovery = screens[-1].split("Header-only recovery:", 1)[-1]
        require("Header-only recovery:" in screens[-1] and
                re.search(r"truncated MAC frame\s+2\s+48\b", recovery) is not None,
                "header recovery must expose the rejected-body reason and both captured headers")
        require("3 received, 3 decoded, 0 rejected" in screens[-1],
                "complete headers must remain accepted when data bodies are missing")
    require("restored medea-test0 to managed mode" in output, "normal cleanup missing")
    if frames:
        diagnostics = [line for line in output.splitlines() if "data sub=0" in line]
        require(diagnostics, "--frames must include frame diagnostics with statistics")
        for line in diagnostics:
            for field in ("ra", "ta", "bssid"):
                address = re.search(r"\b" + field + r"=(" + AP + "|" + CLIENT +
                                    r") \[(" + ID_TOKEN + r")\]", line)
                require(address is not None and
                        identities[address.group(1)] == address.group(2),
                        "frame diagnostics must reuse table IDs for " + field + ": " + line)
    return identities


def run_pipe(binary, environment, frames, hopping=False, header_only=False, graph=False):
    if header_only:
        environment = dict(environment, MEDEA_TEST_HEADER_ONLY="1")
    args = [binary, "medea-test0"] + ([] if hopping else ["6"])
    args += ["--frames"] if frames else []
    args += ["--graph"] if graph else []
    process = subprocess.Popen(args, env=environment, stdin=subprocess.DEVNULL,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        captured = bytearray()
        deadline = time.monotonic() + 6
        while time.monotonic() < deadline:
            ready, _, _ = select.select([process.stdout], [], [], deadline - time.monotonic())
            if not ready:
                break
            chunk = os.read(process.stdout.fileno(), 65536)
            if not chunk:
                break
            captured.extend(chunk)
            expected = b" | 1 / 1" if graph else b"3 received, 3 decoded"
            if captured.count(CLEAR.encode()) >= 3 and expected in captured:
                break
        process.send_signal(signal.SIGINT)
        stdout, stderr = process.communicate(timeout=5)
        require(process.returncode == 0, "CLI failed: " + stderr.decode(errors="replace"))
        require(not stderr, "unexpected runtime errors: " + stderr.decode(errors="replace"))
        decoded = (captured + stdout).decode()
        if graph:
            screens = decoded.split(CLEAR)[1:]
            require(len(screens) >= 2 and all(screen.startswith("Device graph") for screen in screens)
                    and " | 1 / 1" in screens[-1],
                    "--graph must start the live graph with the captured bidirectional link")
            return check_identity_ids(screens)
        identities = check_output(decoded, frames, header_only)
        if hopping:
            require("hopping 2 frequencies" in decoded, "automatic channel discovery did not run")
        return identities
    finally:
        if process.poll() is None:
            process.kill()
            process.wait()


def run_terminal(binary, environment):
    master, slave = pty.openpty()
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 80, 0, 0))
    original = termios.tcgetattr(slave)
    process = subprocess.Popen([binary, "medea-test0", "6", "--frames"], env=environment,
                               stdin=slave, stdout=slave, stderr=slave, close_fds=True)
    output = bytearray()

    def wait_screen(predicate, description, after=0, timeout=0.9):
        deadline = time.monotonic() + timeout
        while True:
            fresh = output[after:].decode().replace("\r\n", "\n")
            if CLEAR in fresh:
                require(fresh.startswith(CLEAR), "every redraw must start by clearing the terminal")
                screen = fresh.rsplit(CLEAR, 1)[1]
                table_ready = (re.search(r"\nPage \d+ \|", screen) and
                               screen.endswith(("q:stop", "Esc: clear")))
                graph_ready = (screen.startswith("Device graph") and "Recent frames:" in screen
                               and screen.endswith("| q quit"))
                if (table_ready or graph_ready) and predicate(screen):
                    require("\x1b" not in screen, "statistics body must not contain terminal commands")
                    return screen
            remaining = deadline - time.monotonic()
            require(remaining > 0, "no immediate redraw for " + description + ": " + fresh)
            ready, _, _ = select.select([master], [], [], remaining)
            require(ready, "no immediate redraw for " + description)
            output.extend(os.read(master, 65536))

    def press(keys, predicate, description):
        after = len(output)
        os.write(master, keys)
        return wait_screen(predicate, description, after)

    def query_is(query, editing=True):
        label = "ID filter: " + (query or "<all>") + (" (editing)" if editing else "")
        return lambda screen: any(line == label or line.startswith(label + " |")
                                  for line in screen.splitlines())

    def client_only(screen):
        networks = screen.split("Networks:", 1)[1].split("Devices:", 1)[0]
        devices = screen.split("Devices:", 1)[1].split("Communications:", 1)[0]
        communications = screen.split("Communications:", 1)[1].split("Unparsed captures:", 1)[0]
        require(AP not in networks, "client ID filter must hide nonmatching AP network rows")
        require(any(line.startswith(CLIENT + " [" + CLIENT_ID + "]")
                    for line in devices.splitlines()) and
                not any(line.startswith(AP) for line in devices.splitlines()),
                "client ID filter must show only the matching device")
        require(AP in communications and CLIENT in communications,
                "client ID filter must preserve both endpoints of its communication")

    def no_matches(screen):
        tables = screen.split("Unparsed captures:", 1)[0].split("Networks:", 1)[1]
        require(AP not in tables and CLIENT not in tables,
                "unmatched ID filter must hide network, device, and communication rows")

    try:
        wait_screen(lambda screen: "3 received, 3 decoded" in screen,
                    "initial capture statistics", timeout=3)
        press(b"g", lambda screen: screen.startswith("Device graph") and " | 1 / 1" in screen,
              "opening the device graph")
        press(b"g", lambda screen: "Communications:" in screen, "returning to tables")
        press(b"n", lambda screen: "Page 2 |" in screen, "next page")
        press(b"p", lambda screen: "Page 1 |" in screen, "previous page")
        press(b"/", query_is(""), "entering ID filter")
        query = ""
        for character in CLIENT_ID[-2:]:
            query += character
            client_only(press(character.encode(), query_is(query), "partial ID " + query))
        client_only(press(b"\r", query_is(query, editing=False), "keeping partial ID"))
        press(b"\x1b", lambda screen: "ID filter:" not in screen, "clearing saved ID filter")
        press(b"/", query_is(""), "editing full ID")
        query = ""
        for character in CLIENT_ID:
            query += character
            filtered = press(character.encode(), query_is(query), "full ID character " + query)
        client_only(filtered)
        query = query[:-1]
        client_only(press(b"\x7f", query_is(query), "backspace in ID filter"))
        no_matches(press(b"\x1b[AZ", query_is(query + "Z"), "arrow key followed by unmatched ID"))
        client_only(press(b"\x08", query_is(query), "restoring ID match with backspace"))
        press(b"\x1b", lambda screen: "ID filter:" not in screen, "clearing edited ID filter")
        press(b"/", query_is(""), "editing command characters")
        query = ""
        for character in "nprq+/g":
            query += character
            no_matches(press(character.encode(), query_is(query), "literal filter character " + character))
            require(process.poll() is None, "editing q must not quit the CLI")
        press(b"\x1b", lambda screen: "ID filter:" not in screen, "restoring all rows")
        press(b"A", query_is("A"), "starting filter by typing an ID")
        final = press(b"\x1b", lambda screen: "ID filter:" not in screen, "clearing typed ID")
        require(AP in final and CLIENT in final, "Escape must restore unfiltered rows immediately")
        os.write(master, b"q")
        process.wait(timeout=5)
        while select.select([master], [], [], 0)[0]:
            output.extend(os.read(master, 65536))
        require(process.returncode == 0, "terminal CLI did not exit cleanly")
        require(termios.tcgetattr(slave) == original, "terminal input settings were not restored")
        decoded = output.decode().replace("\r\n", "\n")
        screens = decoded.split(CLEAR)[1:]
        require(len(screens) >= 4, "n/p keys must trigger a fresh screen")
        identities = check_identity_ids(screens)
        require(any("Page 2 |" in screen for screen in screens), "n key did not select next page")
        require("Page 1 |" in screens[-1], "p key did not return to the first page")
        for screen in screens:
            content = screen.split("\nrestored ", 1)[0]
            lines = content.splitlines()
            require(len(lines) <= 24, "rendered statistics scroll past the 24-line terminal")
            require(all(len(re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", line)) <= 80
                        for line in lines), "rendered statistics wrap past the 80-column terminal")
        table = screens[-1].split("Communications:", 1)[1].split("Unparsed captures:", 1)[0]
        pairs = [line for line in table.splitlines() if AP in line and CLIENT in line]
        require(len(pairs) == 1 and
                re.search(re.escape(AP) + r" \[" + ID_TOKEN + r"\]\s+1\s+1(?:\s|$)", pairs[0]) is not None,
                "terminal must display one AP/client row with one frame in each direction")
        return identities
    finally:
        if process.poll() is None:
            process.kill()
            process.wait()
        os.close(master)
        os.close(slave)


def check_graph_stream(binary, environment):
    with subprocess.Popen([binary, "medea-test0", "6", "--graph-stream"],
                          env=dict(environment, MEDEA_TEST_ESTABLISHED="1"),
                          stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE) as process:
        try:
            require(select.select([process.stdout], [], [], 3)[0], "missing graph baseline")
            baseline = json.loads(process.stdout.readline())
            require(baseline["links"] == [], "first sample must precede synthetic captures")
            require(select.select([process.stdout], [], [], 3)[0], "missing graph counter sample")
            sample = json.loads(process.stdout.readline())
            require(sample["ms"] > baseline["ms"], "counter samples need increasing timestamps")
            require(sample["accessPoints"] == [f"{AP} [{AP_ID}]"],
                    "graph stream must identify the observed access point")
            require(set(sample["devices"]) ==
                    {f"{AP} [{AP_ID}]", f"{CLIENT} [{CLIENT_ID}]", "02:00:00:00:01:02 [AgAAAAEC]"} and
                    (sample["received"], sample["decoded"], sample["rejected"]) == (3, 3, 0),
                    "graph stream must export observed devices and capture counters")
            require(sample["links"] == [[f"{CLIENT} [{CLIENT_ID}]", f"{AP} [{AP_ID}]", 2, 108]],
                    "graph stream must show protected QoS data without a beacon or association")
            process.stdout.close()
            process.wait(timeout=4)
            require(process.returncode == 0 and b"restored medea-test0" in process.stderr.read(),
                    "closing the graph stream must restore managed mode")
        finally:
            if process.poll() is None:
                process.kill()


def check_beacon_only_graph_stream(binary, environment):
    with subprocess.Popen([binary, "medea-test0", "6", "--graph-stream"],
                          env=dict(environment, MEDEA_TEST_BEACON_ONLY="1"),
                          stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE) as process:
        try:
            for _ in range(2):
                require(select.select([process.stdout], [], [], 3)[0], "missing graph sample")
                sample = json.loads(process.stdout.readline())
            require(sample["accessPoints"] == [f"{AP} [{AP_ID}]"] and sample["links"] == [] and
                    sample["ssidHex"] == {f"{AP} [{AP_ID}]": "6c6162"} and
                    sample["received"] == 1 and sample["decoded"] == 1,
                    "a captured beacon must expose its AP without requiring a paired exchange")
        finally:
            process.send_signal(signal.SIGINT)
            process.communicate(timeout=4)


def main():
    binary, shim = (str(Path(argument).resolve()) for argument in sys.argv[1:])
    with tempfile.TemporaryDirectory(prefix="medea-runtime-") as directory:
        for name in ("ip", "iw"):
            command = Path(directory) / name
            command.write_text("#!/bin/sh\n" + ("""case "$*" in
  'dev medea-test0 info') printf 'Interface medea-test0\\n  wiphy 0\\n' ;;
  'phy#0 info') printf 'Wiphy phy0\\n  * 2412 MHz [1] (20.0 dBm)\\n  * 2437 MHz [6] (20.0 dBm)\\n' ;;
esac
""" if name == "iw" else "") + "exit 0\n")
            command.chmod(0o755)
        environment = dict(os.environ, LD_PRELOAD=shim, PATH=directory)
        identities = run_pipe(binary, environment, False)
        require(identities == {AP: AP_ID, CLIENT: CLIENT_ID},
                "device IDs must use canonical eight-character standard base64")
        for frames, hopping, header_only in ((True, False, False),
                                             (False, True, False),
                                             (True, False, True)):
            require(run_pipe(binary, environment, frames, hopping, header_only) == identities,
                    "device and access point IDs must remain stable across CLI runs")
        require(run_terminal(binary, environment) == identities,
                "terminal IDs must match earlier CLI runs")
        require(run_pipe(binary, environment, False, graph=True) == identities,
                "graph IDs must match the IDs in the tables")
        check_graph_stream(binary, environment)
        check_beacon_only_graph_stream(binary, environment)
    print("passed: real CLI refresh, stable IDs, live ID filtering, paging, capture counts, and terminal restoration")


if __name__ == "__main__":
    main()
