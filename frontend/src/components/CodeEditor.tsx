import { useEffect, useMemo, useRef } from "react";
import type { Finding } from "../api/client";
import type { LineMark } from "../lib/findings";
import { SEVERITY } from "../lib/labels";

/** Both columns use the same line height, so marks can be placed by line number. */
const LINE_PX = 21;
const PAD_PX = 12;
const TEXT = "font-mono text-[12.5px] leading-[21px]";

const topOf = (line: number) => `calc(${PAD_PX + (line - 1) * LINE_PX}px - var(--scroll, 0px))`;

/**
 * Code input with line numbers. After a scan, the lines with findings are marked in the number column:
 * a mark opens its finding, and the finding being read is highlighted and scrolled into view.
 */
export function CodeEditor({
  code,
  onChange,
  marks,
  active,
  onPick,
}: {
  code: string;
  onChange: (code: string) => void;
  marks: LineMark[];
  active: Finding | null;
  onPick: (finding: Finding) => void;
}) {
  const frame = useRef<HTMLDivElement>(null);
  const input = useRef<HTMLTextAreaElement>(null);
  const lineCount = code ? code.split("\n").length : 1;
  const numbers = useMemo(() => Array.from({ length: lineCount }, (_, i) => i + 1).join("\n"), [lineCount]);
  const first = active?.location.line_start;
  const last = active?.location.line_end;

  useEffect(() => {
    const el = input.current;
    if (!el || first == null) return;
    const calm = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    el.scrollTo({ top: (first - 1) * LINE_PX - el.clientHeight / 3, behavior: calm ? "auto" : "smooth" });
  }, [active?.id, first]);

  return (
    <div
      ref={frame}
      className="grid h-full min-h-0 grid-cols-[auto_minmax(0,1fr)] grid-rows-[minmax(0,1fr)] overflow-hidden"
    >
      <div className="relative min-h-0 overflow-hidden border-r border-line">
        <pre
          aria-hidden="true"
          className={`m-0 py-3 pr-3 pl-4 text-right text-[var(--com)] select-none ${TEXT}`}
          style={{ transform: "translateY(calc(-1 * var(--scroll, 0px)))" }}
        >
          {numbers}
        </pre>
        {marks.map(({ line, severity, findings }) => {
          const at = findings.findIndex((f) => f.id === active?.id);
          const next = findings[(at + 1) % findings.length];
          const titles = findings.map((f) => f.title).join("; ");
          return (
            <button
              key={line}
              type="button"
              title={titles}
              aria-label={`Line ${line}, ${SEVERITY[severity].label}: ${titles}`}
              aria-current={at >= 0}
              onClick={() => next && onPick(next)}
              className={`absolute inset-x-0 h-[21px] cursor-pointer border-l-[3px] pr-3 text-right font-semibold hover:brightness-125 focus-visible:-outline-offset-2 ${TEXT} ${SEVERITY[severity].pill} ${SEVERITY[severity].edge}`}
              style={{ top: topOf(line) }}
            >
              {line}
            </button>
          );
        })}
      </div>
      <div className="relative min-h-0 min-w-0 overflow-hidden">
        {first != null && last != null && (
          <div
            aria-hidden="true"
            className="absolute inset-x-0 bg-hl shadow-[inset_3px_0_0_var(--hl-edge)]"
            style={{ top: topOf(first), height: (last - first + 1) * LINE_PX }}
          />
        )}
        <textarea
          ref={input}
          aria-label="Solidity code"
          spellCheck={false}
          autoComplete="off"
          wrap="off"
          value={code}
          placeholder="Paste Solidity code here, or drop files or a folder"
          onChange={(e) => onChange(e.target.value)}
          onScroll={(e) => frame.current?.style.setProperty("--scroll", `${e.currentTarget.scrollTop}px`)}
          className={`thin relative block h-full w-full resize-none overflow-auto bg-transparent p-3 whitespace-pre text-ink placeholder:text-ink2 focus-visible:-outline-offset-2 ${TEXT}`}
        />
      </div>
    </div>
  );
}
