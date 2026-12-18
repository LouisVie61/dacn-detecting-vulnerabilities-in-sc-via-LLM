/** Share of the scan screen given to the code column, in percent. */
export const DEFAULT_SPLIT = 40;
/** Narrowest useful columns; `SPLIT_COLUMNS` applies the same limits when the window shrinks. */
const MIN_CODE_PX = 380;
const MIN_RESULTS_PX = 480;
const KEY = "vs-split";

export const SPLIT_COLUMNS = `clamp(${MIN_CODE_PX}px, var(--split), calc(100% - ${MIN_RESULTS_PX}px)) 0px minmax(0, 1fr)`;

/** Percent for a code column of `codePx` inside `totalPx`, keeping both columns usable. */
export function splitPercent(codePx: number, totalPx: number): number {
  if (totalPx <= 0) return DEFAULT_SPLIT;
  const px = Math.max(MIN_CODE_PX, Math.min(codePx, totalPx - MIN_RESULTS_PX));
  return Math.round((px / totalPx) * 1000) / 10;
}

export function parseSplit(saved: string | null): number {
  const value = Number(saved);
  return saved && value > 0 && value < 100 ? value : DEFAULT_SPLIT;
}

export function loadSplit(): number {
  try {
    return parseSplit(localStorage.getItem(KEY));
  } catch {
    return DEFAULT_SPLIT;
  }
}

export function saveSplit(percent: number) {
  try {
    localStorage.setItem(KEY, String(percent));
  } catch {
    /* private mode: the width lasts until reload */
  }
}
