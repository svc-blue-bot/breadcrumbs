---
title: "Claude Code Execution Artefacts (Windows)"
date: 2026-11-28
source: LAB
kind: ai-agents
summary: "What Claude Code leaves on a Windows host, and how to read it."
---

# 1. Summary

AI coding agents are now on a lot of developer and analyst endpoints. Claude Code is one of them. It reads files, edits files, runs shell commands and browses the web on the user's behalf. From a DFIR point of view, that raises a simple question:

**If Claude Code ran on a host, what does it leave behind, and can you reconstruct what it did?**

Quite a lot. Claude Code keeps a full, timestamped, per-session transcript on disk as JSONL. That transcript records every prompt, every tool call (including the exact shell command), and the output that came back. It also keeps versioned backups of files it edited. For an investigator that is closer to command history plus file versioning, with the reasoning in between, than to a normal application log. It still shows what was asked, not who was sitting at the keyboard when it was asked.

This post maps out where those artefacts live on Windows, what's in them, and where the gaps are.

---

# 2. Scope & Environment

## 2.1 Environment

**Host:** Windows 11 Pro (my own machine, my own sessions)

**Claude Code:** Desktop app (Code tab), CLI versions 2.1.326 and 2.1.330

**Install method:** native (bundled with the desktop app)

**Permission mode during testing:** auto

## 2.2 Analytic Scope

This covers what I observed on one Windows host running Claude Code through the desktop app. It does **not** cover:
- Claude Code run directly from a terminal (`claude` CLI on its own). Every transcript on this host had `entrypoint: claude-desktop`
- macOS or Linux
- Cloud sessions (claude.ai/code), which run on Anthropic infrastructure, not the endpoint
- Server-side logs held by Anthropic or an org's admin console

Formats and field names are from these versions and will change. Treat this as a starting point.

**Privacy note:** transcripts contain everything typed into and returned by the agent. In a real case, assume they contain sensitive data (credentials pasted into prompts, file contents, client data) and handle them accordingly.

---

# 3. Where the Artefacts Live

| Location | What it is | DFIR value |
|---|---|---|
| `%USERPROFILE%\.claude\projects\<encoded-path>\<sessionId>.jsonl` | Full session transcript | **High.** Prompts, tool calls, commands, outputs, timestamps |
| `%USERPROFILE%\.claude\projects\<encoded-path>\<sessionId>\subagents\agent-*.jsonl` | Transcripts for sub-agents the main session spawned | High. Separate work streams, easy to miss |
| `%USERPROFILE%\.claude\projects\<encoded-path>\<sessionId>\tool-results\` | Large tool outputs saved outside the transcript | High. The full output when the transcript only holds a pointer |
| `%USERPROFILE%\.claude\file-history\<sessionId>\<hash>@vN` | Versioned backups of files Claude edited | **High.** Before/after content of every edit |
| `%USERPROFILE%\.claude\.credentials.json` | Auth tokens for the signed-in account | **Sensitive.** Credential material. Also worth checking for token theft |
| `%USERPROFILE%\.claude\sessions\<pid>.json` | Live session registry (PID, sessionId, cwd, start time, status) | Medium. Links a PID to a session |
| `%USERPROFILE%\.claude.json` | Global state: projects list, per-project allowed tools, trust acceptance, install method, first start time | Medium. Which folders were trusted and what was pre-approved |
| `%USERPROFILE%\.claude\backups\.claude.json.backup.<epoch-ms>` | Rolling backups of `.claude.json` | Medium. Historical state |
| `%USERPROFILE%\.claude\settings.json` | User settings, permissions, hooks | Medium. Hooks are a persistence/execution point |
| `%USERPROFILE%\.claude\plugins\` | Installed plugins and skills | Medium. Third-party code that runs in the agent |
| `%APPDATA%\Claude\claude-code\<version>\` | The CLI binaries the desktop app runs | Low/Medium. Versions present and when they landed |
| `%APPDATA%\Claude\logs\` | Desktop app logs (`main.log` etc.) | Medium. App-level events |
| `%LOCALAPPDATA%\AnthropicClaude\app-<version>\claude.exe` | Desktop app binary | Execution evidence |

### Project folder naming

The `projects` subfolder name is the working directory with path separators and other non-alphanumeric characters replaced by `-`. So `C:\Users\Lab\Documents\Tooling` becomes `C--Users-Lab-Documents-Tooling`. The mapping is lossy, but the folder name usually tells you which directory the agent was working in, even if the transcript is gone. The `cwd` field inside the transcript gives the exact path.

---

# 4. Session Transcript (JSONL)

This is the main artefact. One JSON object per line, append-only, written as the session runs.

## 4.1 Record types

From one ~2,900-line session:

| Type | What it holds |
|---|---|
| `user` | Prompts from the user **and** tool results returned to the model |
| `assistant` | Model responses, including `tool_use` blocks |
| `system` | Hook output, compaction events, stop reasons |
| `attachment` | Context injected into the conversation |
| `file-history-snapshot` | Pointer from a message to the file backups taken at that point |
| `custom-title` / `agent-name` / `last-prompt` | Session title and latest prompt (handy for triage) |
| `mode` | Permission mode changes |
| `cost-state` | Token cost, total duration, **lines added / removed** |
| `queue-operation` | Messages the user sent while the agent was mid-task |

## 4.2 Fields worth pivoting on

Present on most `user` / `assistant` records:

- `timestamp`: UTC, ISO 8601, millisecond precision
- `sessionId`: matches the filename and the `file-history` folder
- `cwd`: working directory at the time
- `gitBranch`: branch checked out at the time
- `version`: Claude Code version
- `entrypoint`: how it was launched (`claude-desktop` on this host)
- `permissionMode`: e.g. `default`, `acceptEdits`, `plan`, `auto`, `bypassPermissions`. This shows whether the user was approving each action or letting it run
- `uuid` / `parentUuid`: links records into a chain, so you can rebuild the exact order of events
- `isSidechain`: marks sub-agent activity

## 4.3 Command execution

When the agent runs a shell command, the `assistant` record has a `tool_use` block:

```
{
  "type": "tool_use",
  "id": "toolu_01...",
  "name": "PowerShell",
  "input": {
    "command": "Get-ChildItem ...",
    "description": "List files in the project folder",
    "timeout": 120000
  }
}
```

The matching `user` record carries the result, linked by `sourceToolUseID`, with a `toolUseResult` object:

```
"toolUseResult": { "stdout": "...", "stderr": "...", "interrupted": false, "isImage": false }
```

So you get the **exact command, a description of intent, and the full output**, all timestamped. For file tools (`Read`, `Write`, `Edit`) the input includes the target `file_path`, and for edits, the old and new strings. Web and browser tools record URLs and queries the same way.

**Interpretation:**
This is better than most shell history. PowerShell's PSReadLine history gives you the command. This gives you the command, why it was run, what came back, and what the agent did next.

## 4.4 Quick triage with jq

```
# Every shell command with its timestamp
jq -r 'select(.type=="assistant") | .timestamp as $t
  | .message.content[]? | select(.type=="tool_use" and (.name=="PowerShell" or .name=="Bash"))
  | "\($t)  \(.input.command)"' session.jsonl

# Every file the agent wrote or edited
jq -r 'select(.type=="assistant") | .timestamp as $t
  | .message.content[]? | select(.type=="tool_use" and (.name=="Write" or .name=="Edit"))
  | "\($t)  \(.name)  \(.input.file_path)"' session.jsonl

# Tool usage summary
jq -r 'select(.type=="assistant") | .message.content[]? | select(.type=="tool_use") | .name' session.jsonl | sort | uniq -c | sort -rn
```

These run against one file. Sub-agent transcripts sit in their own files under `subagents\`, so run them there too.

---

# 5. File History (Edit Backups)

**Location:** `%USERPROFILE%\.claude\file-history\<sessionId>\`

Each time Claude edits a file, it saves a version of that file named `<hash>@v<N>` (e.g. `a07fcf1cdfe38705@v2`, `@v3`, ...). The `file-history-snapshot` records in the transcript map each backup to:

- the original file path
- `version`
- `backupTime`
- the message that caused it

**Interpretation:**
You can rebuild every version of a file the agent touched, in order, and tie each version to the prompt and tool call that produced it. If someone used the agent to tamper with a script, a config or a document, the earlier versions may still be sitting here after the working copy has been changed or deleted.

---

# 6. Process Artefacts

## 6.1 Process tree

Live process tree for a shell command run by the agent from the desktop app:

```
claude.exe (desktop app, %LOCALAPPDATA%\AnthropicClaude\app-<ver>\)
 └─ claude.exe (utility: node.mojom.NodeService)
     └─ claude.exe (%APPDATA%\Claude\claude-code\<ver>\...\claude.exe --output-format stream-json --input-format stream-json ...)
         └─ cmd.exe
             └─ powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command ...
```

**Interpretation:**
- The agent's shells run as **children of a `claude.exe` whose path is under `%APPDATA%\Claude\claude-code\<version>\`**, launched with `--output-format stream-json`. That is the distinguishing parent.
- PowerShell is launched with `-ExecutionPolicy Bypass -NoProfile -NonInteractive`. In EDR telemetry that command line looks a lot like what attackers use. Expect detections, and expect to need the parent process to tell them apart.
- The command line references a `CLAUDE_CODE_SHELL_LAUNCHER_SCRIPT` environment variable, which is another marker for attribution.

## 6.2 Session registry

`%USERPROFILE%\.claude\sessions\<pid>.json` maps a running CLI PID to its `sessionId`, `cwd`, `startedAt`, `version`, `entrypoint` and `status`. If you have a PID from EDR or a memory image, this file (if it's still there) gets you straight to the right transcript.

---

# 7. Configuration Artefacts

`%USERPROFILE%\.claude.json` holds, per project folder:

- `allowedTools`: tools the user pre-approved for that folder
- `hasTrustDialogAccepted`: whether the user accepted the "trust this folder" prompt

Globally it also holds `installMethod`, `firstStartTime` (first use on this host) and `numStartups`.

`%USERPROFILE%\.claude\backups\` holds timestamped copies of this file (the suffix is epoch milliseconds), so you can see how permissions and trusted folders changed over time.

`settings.json` can define **hooks**: commands Claude Code runs automatically on events such as before or after a tool call. That is a legitimate feature, but it is also a persistence and execution point worth checking in any compromise involving a developer workstation, along with `plugins\`.

---

# 8. Gaps and Gotchas

- **Long paths.** Sub-agent transcripts sit several folders deep under an already-long encoded project name. On this host, PowerShell's `Select-String` failed with "path does not exist" on subagent files that `Get-ChildItem` had just listed, because the full path was over the legacy 260-character limit. Tools without long-path support may silently skip them. Use `\\?\` paths or a long-path-aware tool, and check file counts.
- **Easy to delete.** It's all plain files in the user profile. A user can wipe `.claude\projects` and the transcripts are gone. Look for remnants in VSS, `file-history`, `backups`, and EDR file events.
- **Cleanup.** Claude Code deletes old session transcripts on a schedule set by `cleanupPeriodDays` in `settings.json` (30 days by default, per the settings documentation). `.last-cleanup` records when it last ran. Check the setting first. It's the main retention clock for everything above.
- **Prefetch.** Untested. I couldn't read Prefetch without admin rights on this host.
- **Cloud sessions leave much less.** Sessions run in the cloud happen off the endpoint. You'd see browser artefacts, not transcripts.
- **Output may be elsewhere.** Very large tool outputs are saved under `<sessionId>\tool-results\` with a pointer in the transcript. Don't assume the transcript alone is a complete copy of everything the agent saw.
- **It shows requests, not who made them.** A session records what was asked and done, but not who typed it.

---

# 9. Collection

Minimum set to grab from a host where Claude Code was used:

```
%USERPROFILE%\.claude\            (whole folder)
%USERPROFILE%\.claude.json
%APPDATA%\Claude\logs\
%APPDATA%\Claude\claude-code\     (listing + timestamps is usually enough)
```

For KAPE, a simple custom target pointing at those paths works. Collect the whole `projects` tree, including `subagents` and `tool-results`.

The `.claude` folder includes `.credentials.json`, which holds live auth tokens. Treat the collection as credential material: handle it like you would a browser profile, and don't pass it around casually.

---

# 10. Conclusion & Analytical Observations

Claude Code is unusually well-logged for an endpoint application. The session transcripts give you:

- **What was asked**: the prompts, verbatim (though not who typed them)
- **What was done**: every command, file read, file write and web request, timestamped
- **What came back**: command output and file contents the agent saw
- **What changed**: versioned file backups tied to each edit

If an AI agent was used during an incident, whether by an insider, a compromised account or an attacker who found it installed, its transcript is worth collecting early.

The caveats are the usual ones: it's user-writable, it ages out, and the format will keep changing. Check the version field before you trust any parser, including the jq above.

---

**Sources**

- [Claude Code settings](https://docs.anthropic.com/en/docs/claude-code/settings), Anthropic
- [Claude Code hooks](https://docs.anthropic.com/en/docs/claude-code/hooks), Anthropic
- Direct observation on a Windows 11 host, Claude Code 2.1.326 and 2.1.330, November 2026
