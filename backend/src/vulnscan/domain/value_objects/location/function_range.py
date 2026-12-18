from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class FunctionRange:
    """Line range of a function or modifier, taken from the compiler AST.

    `name` of special functions is `constructor`, `fallback`, `receive`, except an old-style
    constructor (before Solidity 0.5), which keeps the contract's name.
    """

    file: str
    contract: str
    name: str
    line_start: int
    line_end: int

    def contains_line(self, line: int) -> bool:
        return self.line_start <= line <= self.line_end
