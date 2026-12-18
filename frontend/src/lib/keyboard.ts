/** Next item for arrow keys, Home and End in tabs, menus and radio groups; null when the key does not move. */
export function nextIndex(key: string, index: number, count: number): number | null {
  if (count === 0) return null;
  if (key === "ArrowRight" || key === "ArrowDown") return (index + 1) % count;
  if (key === "ArrowLeft" || key === "ArrowUp") return (index - 1 + count) % count;
  if (key === "Home") return 0;
  if (key === "End") return count - 1;
  return null;
}

/** Move focus among the elements with `role` inside the group; returns the new index, or null if nothing moved. */
export function moveFocus(e: React.KeyboardEvent<HTMLElement>, role: string): number | null {
  const items = Array.from(e.currentTarget.querySelectorAll<HTMLElement>(`[role="${role}"]`));
  const next = nextIndex(e.key, items.indexOf(document.activeElement as HTMLElement), items.length);
  if (next == null) return null;
  e.preventDefault();
  items[next]?.focus();
  return next;
}
