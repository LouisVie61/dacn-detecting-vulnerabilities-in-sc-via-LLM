export interface DiffRow {
  kind: "add" | "del" | "ctx" | "gap";
  oldNo?: number;
  newNo?: number;
  text: string;
}

/** Parse the unified diff produced by the backend (difflib) into lines with old and new line numbers. */
export function parseUnifiedDiff(diff: string): DiffRow[] {
  const rows: DiffRow[] = [];
  let oldNo = 0;
  let newNo = 0;
  let seenHunk = false;
  const lines = diff.split("\n");
  if (lines.at(-1) === "") lines.pop(); // drop only what follows the last newline
  for (const line of lines) {
    if (line.startsWith("---") || line.startsWith("+++") || line.startsWith("\\")) continue;
    const hunk = /^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@/.exec(line);
    if (hunk) {
      if (seenHunk) rows.push({ kind: "gap", text: "⋯" });
      seenHunk = true;
      oldNo = Number(hunk[1]);
      newNo = Number(hunk[2]);
      continue;
    }
    if (!seenHunk) continue;
    // An empty context line may lose its leading whitespace passing through an editor: treat it as context.
    const text = line.slice(1);
    if (line[0] === "+") rows.push({ kind: "add", newNo: newNo++, text });
    else if (line[0] === "-") rows.push({ kind: "del", oldNo: oldNo++, text });
    else rows.push({ kind: "ctx", oldNo: oldNo++, newNo: newNo++, text });
  }
  return rows;
}
