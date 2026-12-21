# Klinex

Klinex filters tool arguments and results in Claude Code and Codex. It runs locally and reads a JSON policy on each hook invocation. Both clients use the same Go rule engine.

Use it to give an internal project a consistent alias in source listings, strip customer names from test output, or keep a restricted record out of the model's context.

| Rule | Tool input or output | What happens |
| --- | --- | --- |
| Replace a name, ignoring case | A file contains `SecretProject.init()` | The model sees `GenericTool.init()`. The file stays unchanged. |
| Keep a build number | A log contains `PRIVATE-BUILD-17` | The model sees `build-17`. |
| Deny a tool call | A command mentions `RestrictedProject` | Klinex denies that call before it runs. The turn continues. |
| Withhold a result | One of 500 lines contains `confidential-record-42` | Klinex withholds all 500 lines. The command has already run. |

These examples use [rules.example.json](rules.example.json). Klinex only sees events the client sends to its hooks. Use filesystem permissions or a sandbox to prevent access to sensitive files.

## Install

Build from source with Go 1.22 or later, Make and a POSIX shell. The first build downloads the pinned [shell parser](https://pkg.go.dev/mvdan.cc/sh/v3/syntax). The repository ships no executables.

```sh
git clone https://github.com/19h/klinex.git
cd klinex
make build
```

Preview the example policy locally before installing either plugin.

```sh
printf '%s\n' 'SecretProject PRIVATE-BUILD-17' | KLINEX_POLICY="$PWD/rules.example.json" ./klinex preview
# GenericTool build-17
```

### Claude Code

Run from the checkout to install for your user account.

```sh
claude plugin install klinex --marketplace "$PWD" --scope user
```

Restart Claude Code and open `/hooks`. Check that Klinex handles `PreToolUse`, `PostToolUse` and `PostToolUseFailure`. For one session, use `claude --plugin-dir "$PWD"` instead of installing. The launcher prefers the compiled binary and falls back to `go run .` when the binary is absent.

### Codex

The Codex plugin needs the executable built by `make build` or `make codex`. Register the local marketplace from the checkout.

```sh
codex plugin marketplace add "$PWD"
codex plugin add klinex@klinex-local
codex --enable hooks
```

Open `/hooks` and review both Klinex hooks. Confirm that **Checking confidential arguments** and **Filtering confidential output** are enabled and trusted. Codex skips untrusted hooks. To enable hooks across sessions, run `codex features enable hooks`. This setting applies to all plugins. Review trust again after an update.

## Policy files

Create the policy in your editor. Keep it outside the checkout and restrict read access to your account. Klinex reads the files again for each call. Saving a rule change requires no restart.

| Scope | Default file | Override |
| --- | --- | --- |
| Shared defaults | `~/.config/klinex/rules.json` | Always loaded first if present |
| Claude Code | `~/.claude/klinex.rules.json` | `$CLAUDE_CONFIG_DIR/klinex.rules.json` |
| Codex | `~/.codex/klinex.rules.json` | `$CODEX_HOME/klinex.rules.json` |

Set `KLINEX_POLICY` to an absolute file path to select a different client policy. The shared defaults still apply. For example, to use the same policy for two sessions, start each client from the same shell.

```sh
export KLINEX_POLICY="$HOME/.config/klinex/team.json"
claude
codex --enable hooks
```

Klinex skips missing default files. A missing explicit file, malformed JSON or invalid rule causes Klinex to deny incoming calls. The policy file guard and any blocked paths apply even when all text rules are disabled. Run `./klinex preview` or `./plugins/klinex/klinex codex preview` with text on stdin to check the selected policy. Preview treats stdin as one result string. It does not execute tools or simulate input permissions.

## Configuration

```json
{
  "version": 2,
  "input": "deny",
  "rules": [
    {
      "id": "project",
      "pattern": "redwood",
      "replacement": "generic",
      "ignoreCase": true,
      "preserveCase": true
    },
    {
      "match": "regex",
      "pattern": "private-build-([0-9]+)",
      "replacement": "build-$1",
      "ignoreCase": true
    },
    {
      "action": "deny",
      "pattern": "RestrictedProject",
      "ignoreCase": true
    }
  ]
}
```

### Policy fields

| Field | Default | Behavior |
| --- | --- | --- |
| `version` | Optional | Use `2` for new policies. |
| `rules` | Required unless paths are configured | Array of text rules. Use `[]` for an empty policy. |
| `blocked_paths` | `[]` | Absolute files or directories to protect. Shared and client lists are combined. |
| `input` | `"deny"` | If a replacement would change an argument, deny the call. Set `"replace"` to execute with rewritten arguments. |
| `restore_paths` | `false` | Resolve literal aliases in supported file path arguments. Requires `input: "deny"`. |
| `codexTextFeedback` | `false` | Deliver sanitized plain text without a blocked status on direct Codex calls. See [Codex results](#codex-results). |

**Input rewriting changes what runs.** Rewriting a shell command, destination path or patch can change files on disk. Explicit deny rules take precedence in both input modes. Klinex checks arguments and results before and after rewriting.

### Block filesystem paths

```json
{
  "blocked_paths": ["/foo/bar", "/srv/private records", "/etc/example.key"]
}
```

Use absolute POSIX paths without globs. A directory covers all descendants. The check runs before tool execution and again after any input rewrite. A match denies that call and lets the turn continue. The error omits the protected path, although the client can echo the original arguments.

A search root must be disjoint from every blocked tree. Klinex rejects the whole command if a root contains a protected path. It does not rely on filename patterns, depth limits or pruning to protect the tree.

| Operation with `/foo/bar` blocked | Decision |
| --- | --- |
| `cat /foo/bar/config` or writing a new file under `/foo/bar` | Deny |
| `find / -name '*.foo'` | Deny. The root includes `/foo/bar`. |
| `find /tmp /foo -type f` | Deny. One starting point overlaps. |
| `find .` or `find -name '*.foo'` from `/foo` | Deny. The current directory includes the blocked tree. |
| `find /foo/barista -name '*.foo'` | Allow. The directories are siblings. |

Klinex checks common file arguments, patch headers, shell words, redirections and search roots. It resolves relative paths against the working directory supplied by the client. Local checks also resolve existing symlink prefixes and compare file identities for explicitly blocked files. Remote checks use path text only.

With blocked paths configured, Klinex rejects some safe calls when it cannot establish their scope. Examples include shell substitutions, directory changes, nested shells, PowerShell and `find -exec`. Several search tools assume the current directory is in scope even with explicit arguments. Run a narrower search from a separate directory if you need to work outside a protected tree.

**For mandatory isolation, deny access at the OS or sandbox level.** Hooks inspect arguments. They cannot mediate file opens inside arbitrary programs, follow every link encountered during a walk or prevent a path from changing after approval. Path rules also do not redact text already returned by a tool. Add text rules for that.

### Rule fields

| Field | Default | Behavior |
| --- | --- | --- |
| `pattern` | Required | Nonempty string. |
| `action` | `"replace"` | Replace matching values or use `"deny"` to reject a call or withhold a result. |
| `match` | `"literal"` | Literal substring, `"fulltext"` (same behavior), or `"regex"`. |
| `replacement` | Empty string | Empty removes matched text. Omit for deny rules. |
| `replacement_extent` | `"match"` | Use `"value"` to replace the entire containing string, potentially a whole file. Omit for deny rules. |
| `ignoreCase` | `false` | Match without regard to case. Also accepts the inverse option `case_sensitive`. Conflicting settings are invalid. |
| `preserveCase` | `false` | Copy capitalization by Unicode character position after expanding captures. `RedWooD` becomes `GenEriC`. Extra replacement characters retain their spelling. |
| `id` | Optional | Unique within a file. A client rule with the same ID replaces the shared rule. |
| `enabled` | `true` | Set to `false` to disable a rule. |
| `category` | `"all"` | The only supported category. |

Deny rules scan nested object keys and string values. Replacement rules change string values only. A single deny match covers the entire call or result. To disable one inherited rule, put `{"id":"project","enabled":false}` in the client rules array.

Regular expressions use [Go regexp syntax](https://pkg.go.dev/regexp/syntax). The replacement supports `$1` through `$9` and `$$` for a literal dollar sign. Literal replacements copy dollar signs unchanged. Patterns that can match empty text, lookaround and pattern backreferences are rejected. The prefix `__assist_` is reserved.

Client replacements take priority over shared defaults. Within a file, longer overlapping matches win, then the earlier rule breaks a tie. Replacements never cascade. With `a → b` and `b → c`, the original `a` becomes `b`.

### Path restoration

With `restore_paths` enabled, Klinex reverses aliases in `file_path` for Read, Write and Edit, and in `path` for Glob and Grep. Use case-sensitive literal substring rules with distinct, nonempty replacements. Regex replacements, whole-value replacements and case conversion are incompatible with restoration.

Choose aliases absent from real paths. An alias can redirect a write. Klinex rejects conflicting mappings and checks that masking the restored path returns the requested path. It leaves shell commands, patches, arbitrary MCP arguments and file contents alone during restoration.

## Runtime behavior

### Codex results

Codex accepts hook feedback as a replacement for the model-facing result. By default, Klinex returns a blocked status with the filtered text and a short note explaining that the tool ran. This prevents a nested JavaScript call from receiving the original result. A blocked status alone says nothing about the command's exit code. Check for side effects before retrying. Structured results become JSON text.

Set `"codexTextFeedback": true` only for direct calls where a blocked status would interfere with normal handling. With this setting, plain text replacements preserve the normal call status. **Nested JavaScript receives the original value**, and the outer JavaScript result gets no second pass. Deny matches and changed structured results still block.

Codex can display raw output locally before filtering and repeat a denied command in its feedback. Long-running commands such as `tail -f` can return intermediate output before the completion hook fires. Follow-up stdin writes do not trigger a new input check. See [Codex hook coverage](https://learn.chatgpt.com/docs/hooks#tool-coverage).

### Claude Code results

Claude Code expects rewritten results to match each tool's schema. Klinex constructs replacement results for common built-ins and sends text or content blocks for MCP. Unknown schemas can reject a replacement and expose the original. Avoid patterns that match structural values such as `text`.

[Claude Code failure hooks](https://code.claude.com/docs/en/hooks#posttoolusefailure) cannot replace error text. A replacement match in an error requests a stop. A deny-only match adds a warning. Claude can still see the original error.

### Coverage limits

- Prompts, prior conversations, telemetry, other hooks and tool side effects fall outside this filter.
- Active policies withhold recognized media blocks. Encoded data, unknown media formats and text split across separate results can pass through.
- Klinex rejects direct references to its policy files, including some links and simple path globs. This can block harmless mentions. It cannot inspect every file a subprocess opens.
- Hook failures, timeouts and disabled hooks can leave calls unfiltered. Use OS permissions to restrict which files tools can read.

## Development

```sh
make test     # Go tests and go vet
make smoke    # Build both plugins and run both CLI integrations
```

The smoke tests require Python 3 and both CLIs. They use synthetic fixtures, temporary home directories and loopback model endpoints. The Codex test skips interactive hook review in its disposable environment. Run it only from a trusted checkout. To test just Codex, run `make codex test && python3 codex_smoke.py`.

Tested with Claude Code 2.1.353 and Codex CLI 1.174.0. Rebuild and reinstall after changing the Go code. The clients can cache installed copies.

## License

[MIT](LICENSE)
