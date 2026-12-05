// Spike (a) hook logger: records each hook input and injects a marker into context.
const fs = require("fs");
const path = require("path");
const event = process.argv[2];
let raw = "";
process.stdin.on("data", (c) => (raw += c));
process.stdin.on("end", () => {
  let input = {};
  try { input = JSON.parse(raw); } catch {}
  fs.appendFileSync(path.join(__dirname, "hook-log.jsonl"), JSON.stringify({ event, at: new Date().toISOString(), input }) + "\n");
  let out = {};
  if (event === "PostToolUseFailure" || event === "PostToolUse" || event === "SessionStart") {
    out = { hookSpecificOutput: { hookEventName: event, additionalContext: `AX-MARKER-${event}: injected by the spike hook` } };
  } else if (event === "Stop" && !input.stop_hook_active) {
    out = { decision: "block", reason: "AX-MARKER-Stop: before finishing, say the word STOPSEEN" };
  }
  process.stdout.write(JSON.stringify(out));
});
