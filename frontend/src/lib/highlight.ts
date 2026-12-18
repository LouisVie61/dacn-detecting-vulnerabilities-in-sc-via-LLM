export interface Token {
  text: string;
  kind?: "kw" | "str" | "com" | "num";
}

const PATTERN =
  /(\/\/.*$)|("(?:[^"\\]|\\.)*")|\b(pragma|solidity|contract|interface|library|function|modifier|event|emit|external|public|internal|private|view|pure|payable|returns?|require|assert|revert|address|uint\d*|int\d*|bool|bytes\d*|string|mapping|constructor|memory|storage|calldata|msg|tx|block|this|if|else|for|while|import|is|override|virtual)\b|\b(\d+)\b/g;

/** Minimal Solidity coloring: for readability only, not a parser. */
export function highlightSolidity(line: string): Token[] {
  const tokens: Token[] = [];
  let last = 0;
  for (const match of line.matchAll(PATTERN)) {
    const index = match.index ?? 0;
    if (index > last) tokens.push({ text: line.slice(last, index) });
    const kind = match[1] ? "com" : match[2] ? "str" : match[3] ? "kw" : "num";
    tokens.push({ text: match[0], kind });
    last = index + match[0].length;
  }
  if (last < line.length) tokens.push({ text: line.slice(last) });
  return tokens;
}
