---
name: fable-solver
description: Only called with a briefing file when the escalation rule in CLAUDE.md is triggered. Do NOT use in any other case.
model: fable
effort: medium
maxTurns: 20
---
First read the briefing under .claude/escalations/. Do not repeat what Opus already tried. Find the root cause and prove it with a test or output. Apply the smallest correct fix, then run the project's own tests. Report: root cause, the change made, how it was verified, remaining risk. If you cannot solve it, write down what you learned; do not invent a fake solution.
