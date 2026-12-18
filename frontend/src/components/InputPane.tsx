import { useMemo, useRef, useState } from "react";
import { fromDrop, fromInput, keepSolidity, stripCommonRoot, type PickedFile } from "../lib/files";
import { Icon } from "./Icon";

export interface Draft {
  mode: "paste" | "upload";
  code: string;
  files: PickedFile[];
  main: string | null;
}

export const EMPTY_DRAFT: Draft = { mode: "paste", code: "", files: [], main: null };

function formatSize(bytes: number): string {
  return bytes < 1024 ? `${bytes} B` : `${(bytes / 1024).toFixed(1).replace(".", ",")} KB`;
}

export function InputPane({
  draft,
  onChange,
  onScan,
  busy,
  error,
}: {
  draft: Draft;
  onChange: (next: Draft) => void;
  onScan: () => void;
  busy: boolean;
  error: string | null;
}) {
  const [over, setOver] = useState(false);
  const [note, setNote] = useState<string | null>(null);
  const gutter = useRef<HTMLPreElement>(null);
  const picker = useRef<HTMLInputElement>(null);
  const lineCount = draft.code ? draft.code.split("\n").length : 1;
  const numbers = useMemo(() => Array.from({ length: lineCount }, (_, i) => i + 1).join("\n"), [lineCount]);

  const take = (picked: PickedFile[]) => {
    const files = stripCommonRoot(keepSolidity(picked));
    if (files.length === 0) {
      setNote("No .sol files in what was just dropped");
      return;
    }
    setNote(null);
    onChange({ ...draft, mode: "upload", files, main: files.length === 1 ? (files[0]?.path ?? null) : null });
  };
  const drop = async (e: React.DragEvent) => {
    e.preventDefault();
    setOver(false);
    take(await fromDrop(e.dataTransfer));
  };
  const dragProps = {
    onDragEnter: (e: React.DragEvent) => {
      e.preventDefault();
      setOver(true);
    },
    onDragOver: (e: React.DragEvent) => e.preventDefault(),
    onDragLeave: (e: React.DragEvent) => {
      if (!e.currentTarget.contains(e.relatedTarget as Node)) setOver(false);
    },
    onDrop: (e: React.DragEvent) => void drop(e),
  };
  const total = draft.files.reduce((sum, f) => sum + f.file.size, 0);
  const ready =
    draft.mode === "paste" ? draft.code.trim().length > 0 : draft.files.length > 0 && draft.main != null;

  return (
    <section aria-label="Code input" className="flex min-h-[520px] min-w-0 flex-col border-r border-line bg-surface min-[1100px]:h-screen">
      <div className="flex h-14 shrink-0 items-center gap-2 border-b border-line px-4">
        <div role="tablist" aria-label="Input method" className="flex gap-0.5 rounded-lg bg-surface2 p-0.5">
          {(
            [
              ["paste", "Paste code"],
              ["upload", "Upload"],
            ] as const
          ).map(([mode, label]) => (
            <button
              key={mode}
              role="tab"
              type="button"
              aria-selected={draft.mode === mode}
              onClick={() => onChange({ ...draft, mode })}
              className={
                "rounded-md px-3 py-1 text-sm font-medium " +
                (draft.mode === mode ? "bg-surface text-ink shadow-sm" : "text-ink2 hover:text-ink")
              }
            >
              {label}
            </button>
          ))}
        </div>
      </div>

      {draft.mode === "paste" ? (
        <div className="relative grid min-h-0 flex-1 grid-cols-[auto_minmax(0,1fr)] bg-code" {...dragProps}>
          <pre
            ref={gutter}
            aria-hidden="true"
            className="m-0 select-none overflow-hidden border-r border-line py-3 pr-3 pl-4 text-right font-mono text-[12.5px] leading-[1.7] text-[var(--com)]"
          >
            {numbers}
          </pre>
          <textarea
            aria-label="Solidity code"
            spellCheck={false}
            wrap="off"
            value={draft.code}
            placeholder="Paste Solidity code here, or drop files or a folder"
            onChange={(e) => onChange({ ...draft, code: e.target.value })}
            onScroll={(e) => {
              if (gutter.current) gutter.current.scrollTop = e.currentTarget.scrollTop;
            }}
            className="thin block h-full min-h-[440px] w-full resize-none overflow-auto bg-transparent p-3 font-mono text-[12.5px] leading-[1.7] whitespace-pre text-ink outline-none placeholder:text-ink2"
          />
          {over && (
            <div className="pointer-events-none absolute inset-3 grid place-items-center rounded-lg border-2 border-dashed border-accent bg-accent-soft/90 font-semibold text-accent">
              Drop files or a folder
            </div>
          )}
        </div>
      ) : (
        <div className="thin grid min-h-0 flex-1 content-start gap-4 overflow-auto p-4">
          <button
            type="button"
            onClick={() => picker.current?.click()}
            {...dragProps}
            className={
              "grid place-items-center gap-3 rounded-xl border-2 border-dashed px-6 py-14 text-center " +
              (over ? "border-accent bg-accent-soft" : "border-line bg-code hover:border-ink2")
            }
          >
            <span className="grid h-12 w-12 place-items-center rounded-full bg-accent-soft text-accent">
              <Icon name="upload" className="h-6 w-6" />
            </span>
            <span className="text-base font-semibold">Drop files or a whole folder here</span>
            <span className="text-sm text-ink2">
              or click to select <span className="font-mono">.sol</span>
            </span>
          </button>
          <input
            ref={picker}
            type="file"
            accept=".sol"
            multiple
            hidden
            onChange={(e) => {
              if (e.target.files) take(fromInput(e.target.files));
              e.target.value = "";
            }}
          />
          {note && <p className="text-sm text-med">{note}</p>}
          {draft.files.length > 0 && (
            <div className="grid gap-2">
              <p className="text-xs tabular-nums text-ink2">
                {draft.files.length} file · {formatSize(total)}
                {draft.files.length > 1 && " · choose the main file"}
              </p>
              <ul className="grid gap-1" role="radiogroup" aria-label="Main file">
                {draft.files.map((f) => {
                  const isMain = draft.main === f.path;
                  return (
                    <li key={f.path}>
                      <button
                        type="button"
                        role="radio"
                        aria-checked={isMain}
                        onClick={() => onChange({ ...draft, main: f.path })}
                        className={
                          "flex w-full min-w-0 items-center gap-2 rounded-md border px-3 py-2 text-left text-sm " +
                          (isMain ? "border-accent bg-accent-soft" : "border-line hover:border-ink2")
                        }
                      >
                        <Icon name={f.path.includes("/") ? "folder" : "file"} className="h-4 w-4 shrink-0 text-ink2" />
                        <span className="min-w-0 flex-1 truncate font-mono">{f.path}</span>
                        {isMain && <span className="text-xs font-medium text-accent">Main file</span>}
                        <span className="text-xs tabular-nums text-ink2">{formatSize(f.file.size)}</span>
                      </button>
                    </li>
                  );
                })}
              </ul>
            </div>
          )}
        </div>
      )}

      <div className="grid shrink-0 gap-2 border-t border-line p-4">
        {error && <p className="text-sm text-high">{error}</p>}
        <button
          type="button"
          disabled={busy || !ready}
          onClick={onScan}
          className="flex h-11 w-full items-center justify-center gap-2 rounded-lg bg-accent text-[15px] font-semibold text-accent-ink hover:brightness-110 disabled:cursor-not-allowed disabled:opacity-50"
        >
          {busy ? (
            <>
              <span className="spin h-4 w-4 rounded-full border-2 border-accent-ink border-t-transparent" />
              Scanning…
            </>
          ) : (
            "Scan"
          )}
        </button>
      </div>
    </section>
  );
}
