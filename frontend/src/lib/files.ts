/** Pick `.sol` files from drag and drop (including folders) or the file chooser. */

export interface PickedFile {
  path: string;
  file: File;
}

const SKIP_DIRS = new Set(["node_modules", ".git", "lib", "out", "cache", "artifacts"]);

export function keepSolidity(files: PickedFile[]): PickedFile[] {
  return files
    .filter((f) => f.path.toLowerCase().endsWith(".sol"))
    .filter((f) => !f.path.split("/").slice(0, -1).some((part) => SKIP_DIRS.has(part)))
    .sort((a, b) => a.path.localeCompare(b.path));
}

/** Common root directory is dropped to keep paths short: `proj/src/A.sol` becomes `src/A.sol`. */
export function stripCommonRoot(files: PickedFile[]): PickedFile[] {
  const firstParts = files.map((f) => f.path.split("/"));
  if (files.length === 0 || firstParts.some((p) => p.length < 2)) return files;
  const root = firstParts[0]?.[0];
  if (!root || !firstParts.every((p) => p[0] === root)) return files;
  return files.map((f) => ({ ...f, path: f.path.slice(root.length + 1) }));
}

export function fromInput(list: FileList): PickedFile[] {
  return Array.from(list).map((file) => ({ path: file.webkitRelativePath || file.name, file }));
}

async function walk(entry: FileSystemEntry, prefix: string, out: PickedFile[]): Promise<void> {
  if (entry.isFile) {
    const file = await new Promise<File>((resolve, reject) =>
      (entry as FileSystemFileEntry).file(resolve, reject),
    );
    out.push({ path: prefix + file.name, file });
  } else if (entry.isDirectory) {
    const reader = (entry as FileSystemDirectoryEntry).createReader();
    for (;;) {
      const batch = await new Promise<FileSystemEntry[]>((resolve, reject) =>
        reader.readEntries(resolve, reject),
      );
      if (batch.length === 0) break;
      for (const child of batch) await walk(child, `${prefix}${entry.name}/`, out);
    }
  }
}

export async function fromDrop(data: DataTransfer): Promise<PickedFile[]> {
  const entries = Array.from(data.items)
    .map((item) => item.webkitGetAsEntry?.())
    .filter((e): e is FileSystemEntry => e != null);
  if (entries.length === 0) return fromInput(data.files);
  const out: PickedFile[] = [];
  for (const entry of entries) await walk(entry, "", out);
  return out;
}

/** Guess a file name for pasted code: the first contract name, if any. */
export function nameForPastedCode(code: string): string {
  const match = /\b(?:contract|library|interface)\s+(\w+)/.exec(code);
  return `${match?.[1] ?? "untitled"}.sol`;
}
