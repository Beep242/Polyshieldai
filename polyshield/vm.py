"""Layer 3 (execution): a tiny stack VM that runs the decoded representation.

The VM only ever runs *inside* the secure runtime, on an instruction list that
was just decoded for this one call. It has no I/O, no attribute access, no
imports — it can do arithmetic, comparisons, branches, and a fixed set of safe
builtins, and nothing else. That is what "executes only the decoded sensitive
logic" means here: the attack surface of the executor is this file alone.
"""

from __future__ import annotations

import operator


class VMError(Exception):
    pass


_BINOP_FN = {
    "+": operator.add, "-": operator.sub, "*": operator.mul,
    "/": operator.truediv, "%": operator.mod, "**": operator.pow,
    "//": operator.floordiv,
}
_CMP_FN = {
    "<": operator.lt, "<=": operator.le, ">": operator.gt, ">=": operator.ge,
    "==": operator.eq, "!=": operator.ne,
}
_CALL_FN = {"min": min, "max": max, "abs": abs, "round": round}

MAX_STEPS = 100_000


def run(code: list, inputs: dict):
    """Execute IR `code` with named `inputs`; return the value left by RET."""
    stack: list = []
    ip = 0
    steps = 0
    while ip < len(code):
        steps += 1
        if steps > MAX_STEPS:
            raise VMError("instruction budget exceeded")
        op, arg = code[ip]
        if op == "PUSH":
            stack.append(arg)
            ip += 1
        elif op == "LOAD":
            if arg not in inputs:
                raise VMError(f"missing input {arg!r}")
            stack.append(inputs[arg])
            ip += 1
        elif op == "POP":
            stack.pop()
            ip += 1
        elif op == "BINOP":
            b = stack.pop(); a = stack.pop()
            stack.append(_BINOP_FN[arg](a, b))
            ip += 1
        elif op == "CMP":
            b = stack.pop(); a = stack.pop()
            stack.append(bool(_CMP_FN[arg](a, b)))
            ip += 1
        elif op == "NOT":
            stack.append(not stack.pop())
            ip += 1
        elif op == "CALL":
            name, argc = arg
            args = [stack.pop() for _ in range(argc)][::-1]
            stack.append(_CALL_FN[name](*args))
            ip += 1
        elif op == "JMP":
            ip = arg
        elif op == "JMPF":
            if not stack.pop():
                ip = arg
            else:
                ip += 1
        elif op == "JMPF_KEEP":          # short-circuit `and`: keep falsey value
            if not stack[-1]:
                ip = arg
            else:
                ip += 1
        elif op == "JMPT_KEEP":          # short-circuit `or`: keep truthy value
            if stack[-1]:
                ip = arg
            else:
                ip += 1
        elif op == "RET":
            break
        else:
            raise VMError(f"unknown opcode {op!r}")
    if not stack:
        raise VMError("program produced no result")
    return stack[-1]
