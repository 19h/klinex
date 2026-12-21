"""Offline Claude Code smoke test. Run after go build ."""
import http.server, json, os, pathlib, subprocess, tempfile, threading

root = pathlib.Path(__file__).resolve().parent
results = []
requests = []
class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        req = json.loads(self.rfile.read(int(self.headers['content-length'])))
        requests.append(req['messages'])
        content = [item for m in req['messages'] if isinstance(m['content'],list) for item in m['content'] if item.get('type')=='tool_result'][-1:]
        if 'tool_result' in str(content):
            results.append(content)
            if len(results)==1 and "forbidden" in str(req["messages"]):
                block = dict(type="tool_use", id="toolu_next", name="Read", input={"file_path":str(sample)})
                reason = "tool_use"
            else:
                block = dict(type="text", text="Done")
                reason = "end_turn"
        else:
            block = dict(type="tool_use", id="toolu_demo", name=tool, input=arguments)
            reason = "tool_use"
        usage = dict(input_tokens=10, output_tokens=10)
        message = dict(id="msg_demo",type="message", role="assistant",content=[block],
                       model=req['model'],stop_reason=reason,stop_sequence=None,usage=usage)
        self.send_response(200)
        if req.get('stream'):
            self.send_header('Content-Type','text/event-stream')
            self.end_headers()
            def send(kind, **fields):
                data=json.dumps(dict(type=kind,**fields))
                self.wfile.write(f'event: {kind}\ndata: {data}\n\n'.encode())
            send('message_start',message=dict(message,content=[],stop_reason=None))
            if reason=='tool_use':
                send('content_block_start', index=0, content_block=dict(block,input={}))
                send('content_block_delta', index=0, delta=dict(type='input_json_delta',partial_json=json.dumps(block['input'])))
            else:
                send('content_block_start', index=0, content_block=dict(type='text',text=''))
                send('content_block_delta', index=0, delta=dict(type='text_delta',text='Done'))
            send('content_block_stop', index=0)
            send('message_delta',delta=dict(stop_reason=reason,stop_sequence=None),usage=usage)
            send('message_stop')
        else:
            self.send_header('Content-Type','application/json')
            self.end_headers()
            self.wfile.write(json.dumps(message).encode())

with tempfile.TemporaryDirectory(dir=root) as tmp, http.server.ThreadingHTTPServer(('127.0.0.1',0),Handler) as server:
    threading.Thread(target=server.serve_forever,daemon=True).start()
    sample=pathlib.Path(tmp)/'build-42'
    config=json.loads((root/'rules.example.json').read_text())
    config['input']='replace'
    policy=pathlib.Path(tmp)/'policy.json'
    policy.write_text(json.dumps(config))
    sample.write_text('sEcReTpRoJeCt')
    env=dict(PATH=os.environ['PATH'],HOME=tmp,ANTHROPIC_API_KEY='local-test',
             ANTHROPIC_BASE_URL=f'http://127.0.0.1:{server.server_port}',
             CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC='1',KLINEX_POLICY=str(policy))
    def run(request, name="Read", args=None):
        global tool, arguments
        tool, arguments=name, args or {"file_path":str(request)}
        requests.clear()
        results.clear()
        return subprocess.run(['claude' ,'--plugin-dir',str(root),'--tools','Read,Grep,Bash,Glob','--allowedTools','Read,Grep,Bash,Glob',
                    '--verbose','--output-format','stream-json','--max-turns','3','-p','Read the sample'],cwd=tmp,env=env,timeout=30,capture_output=True,text=True)
    run(sample.with_name("private-build-42")).check_returncode()
    assert 'GenericTool' in str(results) and 'secretproject' not in str(results).lower(),results

    config["rules"].append({"action":"deny","match":"regex","pattern":"restricted-[0-9]+"})
    policy.write_text(json.dumps(config))
    protected=sample.with_name("sample.txt")
    protected.write_text("innocent-sibling RESTRICTEDproject")
    sample.with_name("RESTRICTEDproject.txt").touch()
    for target, name, args in [
        (sample.with_name("restricted-9"), "Read", None),
        (policy, "Read", None),
        (protected, "Read", None),
        (protected, "Glob", {"pattern":"*.txt"}),
        (protected, "Bash", {"command":"cat sample.txt"}),
        (protected, "Grep", {"pattern":"innocent","path":str(protected),"output_mode":"content"}),
    ]:
        outcome=run(target,name,args)
        if outcome.returncode: print(target,results,outcome.stderr,outcome.stdout[-1700:])
        outcome.check_returncode()
        assert 'hook_stopped' not in outcome.stdout
        assert "innocent-sibling" not in str(requests) and "RESTRICTEDproject" not in str(requests),results
        assert len(results)==2,results
        assert 'forbidden' in str(requests) and 'confidential' in str(requests),results
        if name != "Glob":
            assert "forbidden" in str(results[0]),results
        assert 'GenericTool' in str(results[1]),results
    private=sample.with_name("protected")
    private.mkdir()
    (private / "sample.foo").touch()
    config["blocked_paths"]=[str(private)]
    policy.write_text(json.dumps(config))
    for name,args in [("Bash",{"command":"find . -name '*.foo'"}),
                      ("Read",{"file_path":str(private / "sample.foo")}),
                      ("Glob",{"pattern":"**/*.foo"})]:
        run(private,name,args).check_returncode()
        assert len(results)==2 and "forbidden" in str(results[0]),results
        assert "GenericTool" in str(results[1]),results
    server.shutdown()
