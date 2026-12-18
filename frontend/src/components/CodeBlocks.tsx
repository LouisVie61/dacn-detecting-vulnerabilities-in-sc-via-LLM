import { parseUnifiedDiff } from "../lib/diff";
import { highlightSolidity } from "../lib/highlight";

function Highlighted({ line }: { line: string }) {
  return (
    <>
      {highlightSolidity(line).map((t, i) =>
        t.kind ? (
          <span key={i} className={`tok-${t.kind}`}>
            {t.text}
          </span>
        ) : (
          t.text
        ),
      )}
    </>
  );
}

const CELL = "whitespace-pre pr-4";
const LINE_NO = "w-[1%] select-none pr-3 pl-4 text-right text-[var(--com)]";

/** Code around the finding location, the flagged line highlighted. */
export function CodeExcerpt({
  content,
  lineStart,
  lineEnd,
  context = 3,
}: {
  content: string;
  lineStart: number;
  lineEnd: number;
  context?: number;
}) {
  const lines = content.split("\n");
  const first = Math.max(1, lineStart - context);
  const last = Math.min(lines.length, lineEnd + context);
  const rows = [];
  for (let n = first; n <= last; n++) {
    const hit = n >= lineStart && n <= lineEnd;
    rows.push(
      <tr key={n} className={hit ? "bg-hl" : ""}>
        <td className={LINE_NO + (hit ? " text-ink shadow-[inset_3px_0_0_var(--hl-edge)]" : "")}>{n}</td>
        <td className={CELL}>
          <Highlighted line={lines[n - 1] ?? ""} />
        </td>
      </tr>,
    );
  }
  return (
    <table className="my-2 w-full border-collapse font-mono text-[12.5px] leading-[1.75]">
      <tbody>{rows}</tbody>
    </table>
  );
}

/** Diff before and after the fix, with old and new line numbers. */
export function DiffView({ diff }: { diff: string }) {
  return (
    <table className="my-2 w-full border-collapse font-mono text-[12.5px] leading-[1.75]">
      <tbody>
        {parseUnifiedDiff(diff).map((row, i) =>
          row.kind === "gap" ? (
            <tr key={i}>
              <td colSpan={4} className="select-none bg-surface2/60 px-4 text-ink2">
                ⋯
              </td>
            </tr>
          ) : (
            <tr key={i} className={row.kind === "add" ? "bg-add" : row.kind === "del" ? "bg-del" : ""}>
              <td className={LINE_NO}>{row.oldNo ?? ""}</td>
              <td className="w-[1%] select-none pr-2 text-right text-[var(--com)]">{row.newNo ?? ""}</td>
              <td
                className={
                  "w-[1%] select-none pr-2 font-semibold " +
                  (row.kind === "add" ? "text-ok" : row.kind === "del" ? "text-high" : "")
                }
              >
                {row.kind === "add" ? "+" : row.kind === "del" ? "−" : ""}
              </td>
              <td className={CELL}>
                <Highlighted line={row.text} />
              </td>
            </tr>
          ),
        )}
      </tbody>
    </table>
  );
}
