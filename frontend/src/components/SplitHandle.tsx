import { type KeyboardEvent, type PointerEvent, useRef } from "react";
import { DEFAULT_SPLIT, splitPercent } from "../lib/split";

const STEP_PX = 32;

/**
 * Border between the code and the results. Drag it, or focus it and use the arrow keys; double-click resets.
 * While dragging it only moves the `--split` variable of its parent, so the page does not re-render on each move.
 */
export function SplitHandle({ percent, onChange }: { percent: number; onChange: (percent: number) => void }) {
  // Distance from the border to where it was grabbed, so it does not jump to the pointer.
  const grab = useRef(0);
  const at = (e: PointerEvent<HTMLElement>) => {
    const box = e.currentTarget.parentElement!.getBoundingClientRect();
    return splitPercent(e.clientX - grab.current - box.left, box.width);
  };
  const onKeyDown = (e: KeyboardEvent<HTMLElement>) => {
    const box = e.currentTarget.parentElement!.getBoundingClientRect();
    const now = e.currentTarget.getBoundingClientRect().left - box.left;
    const target = {
      ArrowLeft: now - STEP_PX,
      ArrowRight: now + STEP_PX,
      Home: 0,
      End: box.width,
    }[e.key];
    if (target == null) return;
    e.preventDefault();
    onChange(splitPercent(target, box.width));
  };
  return (
    <div
      role="separator"
      tabIndex={0}
      aria-orientation="vertical"
      aria-label="Code width"
      aria-valuemin={0}
      aria-valuemax={100}
      aria-valuenow={Math.round(percent)}
      title="Drag to resize, double-click to reset"
      onKeyDown={onKeyDown}
      onDoubleClick={() => onChange(DEFAULT_SPLIT)}
      onPointerDown={(e) => {
        if (e.button !== 0) return;
        e.preventDefault(); // no text selection while dragging
        e.currentTarget.focus({ preventScroll: true });
        grab.current = e.clientX - e.currentTarget.getBoundingClientRect().left;
        e.currentTarget.setPointerCapture(e.pointerId);
      }}
      onPointerMove={(e) => {
        if (!e.currentTarget.hasPointerCapture(e.pointerId)) return;
        e.currentTarget.parentElement!.style.setProperty("--split", `${at(e)}%`);
      }}
      onPointerUp={(e) => {
        if (e.currentTarget.hasPointerCapture(e.pointerId)) onChange(at(e));
      }}
      onPointerCancel={(e) => e.currentTarget.parentElement!.style.setProperty("--split", `${percent}%`)}
      className="group relative z-10 hidden w-0 cursor-col-resize touch-none outline-none min-[1100px]:block"
    >
      {/* Wider than the line it shows, so it is easy to grab; mostly over the empty margin of the results. */}
      <span className="absolute inset-y-0 -left-1 w-4" />
      <span className="absolute inset-y-0 -left-0.5 w-[3px] transition-colors group-hover:bg-accent group-focus-visible:bg-accent group-active:bg-accent" />
      <span className="absolute top-1/2 -left-[3px] h-10 w-[5px] -translate-y-1/2 rounded-full bg-ink2 transition-colors group-hover:bg-accent group-focus-visible:bg-accent" />
    </div>
  );
}
