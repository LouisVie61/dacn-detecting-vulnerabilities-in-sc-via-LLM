import { useEffect, useRef, useState } from "react";
import { exportScan, type ExportFormat } from "../api/client";
import { moveFocus } from "../lib/keyboard";
import { Icon } from "./Icon";

type Choice = ExportFormat | "pdf";

const CHOICES: { key: Choice; label: string }[] = [
  { key: "pdf", label: "PDF" },
  { key: "html", label: "HTML" },
  { key: "md", label: "Markdown" },
  { key: "json", label: "JSON" },
];

function download(blob: Blob, filename: string) {
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/**
 * "Export" button in the result pane. PDF: opens the HTML report in a new tab for the user to print as PDF
 * (v0 does not generate PDF on the server).
 */
export function ExportMenu({ scanId, disabled }: { scanId: string; disabled?: boolean }) {
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const ref = useRef<HTMLDivElement>(null);
  const trigger = useRef<HTMLButtonElement>(null);
  const menu = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!open) return;
    menu.current?.querySelector<HTMLElement>('[role="menuitem"]')?.focus();
    const close = (e: MouseEvent) => {
      if (!ref.current?.contains(e.target as Node)) setOpen(false);
    };
    const escape = (e: KeyboardEvent) => {
      if (e.key !== "Escape") return;
      setOpen(false);
      trigger.current?.focus();
    };
    document.addEventListener("mousedown", close);
    document.addEventListener("keydown", escape);
    return () => {
      document.removeEventListener("mousedown", close);
      document.removeEventListener("keydown", escape);
    };
  }, [open]);

  const pick = async (choice: Choice) => {
    setOpen(false);
    setError(null);
    setBusy(true);
    try {
      if (choice === "pdf") {
        const { blob } = await exportScan(scanId, "html");
        const tab = window.open(URL.createObjectURL(blob), "_blank");
        if (!tab) throw new Error("The browser blocked the new tab. Allow pop-ups for this page, then export again.");
        tab.addEventListener("load", () => tab.print(), { once: true });
      } else {
        const { blob, filename } = await exportScan(scanId, choice);
        download(blob, filename);
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : "Could not export the file");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="relative shrink-0" ref={ref}>
      <button
        ref={trigger}
        type="button"
        disabled={disabled || busy}
        aria-haspopup="menu"
        aria-expanded={open}
        onClick={() => setOpen(!open)}
        className="flex h-9 items-center gap-1.5 rounded-md bg-accent px-3 text-sm font-semibold text-accent-ink transition hover:brightness-110 disabled:cursor-not-allowed disabled:opacity-50"
      >
        <Icon name="download" />
        {busy ? "Exporting…" : "Export"}
        <Icon name="down" className="h-3.5 w-3.5" />
      </button>
      {open && (
        <div
          ref={menu}
          role="menu"
          aria-label="Export format"
          onKeyDown={(e) => {
            if (e.key === "Tab") setOpen(false);
            else moveFocus(e, "menuitem");
          }}
          className="absolute right-0 z-40 mt-1.5 w-44 rounded-lg border border-line bg-surface p-1 shadow-xl"
        >
          {CHOICES.map((c) => (
            <button
              key={c.key}
              role="menuitem"
              tabIndex={-1}
              type="button"
              onClick={() => void pick(c.key)}
              className="w-full rounded-md px-3 py-2 text-left text-sm hover:bg-surface2"
            >
              {c.label}
            </button>
          ))}
        </div>
      )}
      {error && <p role="alert" className="absolute right-0 z-10 mt-1 w-56 rounded-md border border-line bg-surface p-2 text-xs text-high">{error}</p>}
    </div>
  );
}
