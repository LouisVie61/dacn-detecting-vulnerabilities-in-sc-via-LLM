/** Path with the folder muted and the file name strong; on narrow screens the folder takes its own line. */
export function FilePath({ path }: { path: string }) {
  const slash = path.lastIndexOf("/") + 1;
  return (
    <span className="font-mono wrap-anywhere">
      {slash > 0 && <span className="block text-xs text-ink2 md:inline md:text-[length:inherit]">{path.slice(0, slash)}</span>}
      <span className="font-semibold">{path.slice(slash)}</span>
    </span>
  );
}
