import { useRef, useState } from "react";
import type { Finding } from "../api/client";
import { fromDrop, fromInput, keepSolidity, stripCommonRoot, type PickedFile } from "../lib/files";
import type { LineMark } from "../lib/findings";
import { moveFocus } from "../lib/keyboard";
import { formatCount, formatSize } from "../lib/labels";
import { CodeEditor } from "./CodeEditor";
import { Icon } from "./Icon";

export interface Draft {
  mode: "paste" | "upload";
  code: string;
  files: PickedFile[];
  main: string | null;
}

export const EMPTY_DRAFT: Draft = { mode: "paste", code: "", files: [], main: null };

const MODES = [
  ["paste", "Paste code"],
  ["upload", "Upload"],
] as const;

export function InputPane({
  draft,
  onChange,
  onScan,
  busy,
  error,
  marks,
  active,
  onPick,
}: {
  draft: Draft;
  onChange: (next: Draft) => void;
  onScan: () => void;
  busy: boolean;
  error: string | null;
  /** Lines with findings in the shown code; empty once the code no longer matches the scan. */
  marks: LineMark[];
  active: Finding | null;
  onPick: (finding: Finding) => void;
}) {
  const [over, setOver] = useState(false);
  const [note, setNote] = useState<string | null>(null);
  const picker = useRef<HTMLInputElement>(null);

  const take = (picked: PickedFile[]) => {
    const files = stripCommonRoot(keepSolidity(picked));
    if (files.length === 0) {
      setNote("No .sol files found. Choose Solidity files, or a folder that contains them.");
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
    <section aria-label="Code input" className="flex h-[55vh] min-h-[360px] min-w-0 flex-col border-b border-line bg-surface min-[1100px]:h-screen min-[1100px]:border-r min-[1100px]:border-b-0">
      <div className="flex h-14 shrink-0 items-center gap-2 border-b border-line px-4">
        <div
          role="tablist"
          aria-label="Input method"
          className="flex gap-0.5 rounded-lg bg-surface2 p-0.5"
          onKeyDown={(e) => {
            const mode = MODES[moveFocus(e, "tab") ?? -1]?.[0];
            if (mode) onChange({ ...draft, mode });
          }}
        >
          {MODES.map(([mode, label]) => (
            <button
              key={mode}
              id={`input-tab-${mode}`}
              role="tab"
              type="button"
              tabIndex={draft.mode === mode ? 0 : -1}
              aria-controls="input-panel"
              aria-selected={draft.mode === mode}
              onClick={() => onChange({ ...draft, mode })}
              className={
                "rounded-md px-3 py-1 text-sm font-medium transition-colors " +
                (draft.mode === mode ? "bg-surface text-ink shadow-sm" : "text-ink2 hover:text-ink")
              }
            >
              {label}
            </button>
          ))}
        </div>
      </div>

      {draft.mode === "paste" ? (
        <div
          role="tabpanel"
          id="input-panel"
          aria-labelledby="input-tab-paste"
          className="relative min-h-0 flex-1 bg-code"
          {...dragProps}
        >
          <CodeEditor
            code={draft.code}
            onChange={(code) => onChange({ ...draft, code })}
            marks={marks}
            active={active}
            onPick={onPick}
          />
          {over && (
            <div className="pointer-events-none absolute inset-3 grid place-items-center rounded-lg border-2 border-dashed border-accent bg-accent-soft/90 font-semibold text-accent">
              Drop files or a folder
            </div>
          )}
        </div>
      ) : (
        <div
          role="tabpanel"
          id="input-panel"
          aria-labelledby="input-tab-upload"
          className="thin grid min-h-0 flex-1 content-start gap-4 overflow-auto p-4"
        >
          <button
            type="button"
            onClick={() => picker.current?.click()}
            {...dragProps}
            className={
              "grid place-items-center gap-3 rounded-xl border-2 border-dashed px-6 py-8 text-center transition-colors min-[1100px]:py-14 " +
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
          {note && <p role="alert" className="text-sm text-med">{note}</p>}
          {draft.files.length > 0 && (
            <div className="grid gap-2">
              <p className="text-xs tabular-nums text-ink2">
                {formatCount(draft.files.length, "file")}, {formatSize(total)}.
                {draft.files.length > 1 && " Choose the main file to scan."}
              </p>
              <ul
                className="grid gap-1"
                role="radiogroup"
                aria-label="Main file"
                onKeyDown={(e) => {
                  const file = draft.files[moveFocus(e, "radio") ?? -1];
                  if (file) onChange({ ...draft, main: file.path });
                }}
              >
                {draft.files.map((f, i) => {
                  const isMain = draft.main === f.path;
                  return (
                    <li key={f.path} role="none">
                      <button
                        type="button"
                        role="radio"
                        aria-checked={isMain}
                        tabIndex={isMain || (draft.main == null && i === 0) ? 0 : -1}
                        onClick={() => onChange({ ...draft, main: f.path })}
                        className={
                          "flex w-full min-w-0 items-center gap-2 rounded-md border px-3 py-2 text-left text-sm transition-colors " +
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
        {error && <p role="alert" className="text-sm text-high">{error}</p>}
        <button
          type="button"
          disabled={busy || !ready}
          onClick={onScan}
          className="flex h-11 w-full items-center justify-center gap-2 rounded-lg bg-accent text-[15px] font-semibold text-accent-ink transition hover:brightness-110 disabled:cursor-not-allowed disabled:opacity-50"
        >
          {busy ? (
            <>
              <span className="spin h-4 w-4 rounded-full border-2 border-accent-ink border-t-transparent" aria-hidden="true" />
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
