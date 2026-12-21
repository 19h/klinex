"""Integration test using a disposable Codex home and a local Responses endpoint."""
import http.server
import json
import os
from pathlib import Path
import subprocess
import tempfile
import threading

ROOT = Path(__file__).resolve().parent
commands = ["cat sample.txt", "cat private.txt", "cat RestrictedProject", "cat klinex.rules.json", "cat sample.txt; exit 1", "cat private-build-42", "printf done", "find . -name '*.foo'", "find public -name '*.foo'"]
requests = []


class Model(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers['content-length'])))
        requests.append(body['input'])
        step = len(requests) - 1
        self.send_response(200)
        self.send_header('Content-Type', 'text/event-stream')
        self.end_headers()

        def event(kind, **fields):
            data = json.dumps(dict(type=kind, **fields))
            self.wfile.write(f"event: {kind}\ndata: {data}\n\n".encode())

        event("response.created", response={"id": f"resp_{step}"})
        if step < len(commands):
            item = dict(type="function_call", name="exec_command", call_id=f"call_{step}",
                        arguments=json.dumps({"cmd": commands[step]}))
        else:
            item = dict(type="message", role="assistant", id="msg_end",
                        content=[dict(type="output_text", text="Done")])
        event("response.output_item.done", item=item)
        event("response.completed", response={"id": f"resp_{step}", "status": "completed", "output": [item]})


with tempfile.TemporaryDirectory(dir=ROOT) as folder, http.server.ThreadingHTTPServer(("127.0.0.1", 0), Model) as server:
    home = Path(folder)
    env = dict(PATH=os.environ["PATH"], HOME=folder, CODEX_HOME=folder)
    def cli(*args):
        return subprocess.run(["codex", *args], env=env, cwd=folder, capture_output=True,
                              text=True, timeout=30, stdin=subprocess.DEVNULL, check=True)

    cli("plugin", "marketplace", "add", str(ROOT))
    cli("plugin", "add", "klinex@klinex-local")
    config = json.loads((ROOT / "rules.example.json").read_text())
    config["input"] = "replace"
    config["blocked_paths"] = [str(home / "protected")]
    for directory in ("protected", "public"):
        (home / directory).mkdir()
        (home / directory / "sample.foo").touch()
    (home / "klinex.rules.json").write_text(json.dumps(config))
    (home / "build-42").write_text("rewritten input reached the fixture")
    (home / "sample.txt").write_text("SecretProject")
    (home / "private.txt").write_text("confidential-record-123 sibling-text")
    with (home / "config.toml").open("a") as f:
        f.write(f"""
[model_providers.loopback]
name = "loopback"
base_url = "http://127.0.0.1:{server.server_port}/v1"
wire_api = "responses"
request_max_retries = 0
stream_max_retries = 0
""")
    threading.Thread(target=server.serve_forever, daemon=True).start()
    for direct in (False, True):
        config["codexTextFeedback"] = direct
        (home / "klinex.rules.json").write_text(json.dumps(config))
        requests.clear()
        # Only the test plugin is installed in this disposable home.
        result = cli("exec", "--ephemeral", "--skip-git-repo-check", "--enable", "hooks",
                     "--dangerously-bypass-hook-trust", "-c", 'model_provider="loopback"',
                     "-m", "gpt-5.4", "Run the local fixture.")
        assert "hook: PreToolUse" in result.stderr
        expected = 1 if direct else 3
        assert result.stderr.count("PostToolUse Blocked") == expected, result.stderr[-1800:]
        outputs = [next(x["output"] for x in reversed(items) if x["type"]=="function_call_output")
                   for items in requests[1:]]
        assert len(outputs) == len(commands), outputs
        assert "GenericTool" in str(outputs[0]) and "SecretProject" not in str(outputs)
        for i, output in enumerate(outputs):
            assert ("[Klinex] The tool ran." in str(output)) == (not direct and i in (0, 4)), outputs
        assert "sibling-text" not in str(outputs)
        assert all("forbidden" in str(x) for x in outputs[1:4])
        assert "GenericTool" in str(outputs[4]), outputs
        assert "rewritten input reached the fixture" in str(outputs[5]), outputs
        assert "done" in str(outputs[6])
        assert "forbidden" in str(outputs[7]), outputs
        assert "public/sample.foo" in str(outputs[8]), outputs
        print("Codex tool filtering passed")
    server.shutdown()
