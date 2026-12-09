"""Layer 1 (front half): lower 'sensitive logic' into an unusual representation.

The protected representation in this prototype is a flat, stack-based
instruction list — deliberately unlike the source it came from. A proprietary
formula written as a short Python expression is compiled here into opcodes such
as PUSH / LOAD / BINOP / JUMP_IF_FALSE. That opcode list is what gets encrypted;
no one downstream sees the original expression.

In production this lowering is where the "AI transforms code into an unusual
protected representation" step lives — the representation would be learned,
mutated per build, and far less legible than this. The stack IR here is a
faithful, inspectable stand-in for that idea.

Only a restricted expression subset is accepted, so the representation is fully
defined and the VM that runs it (vm.py) is tiny and auditable.
"""

from __future__ import annotations

import ast


# --- Instruction set -------------------------------------------------------
# Each instruction is (op, arg). arg is None where unused.
#   PUSH   const            push a literal
#   LOAD   name             push a parameter value
#   BINOP  "+"|"-"|...       pop b, a; push (a op b)
#   CMP    "<"|"=="|...      pop b, a; push bool(a op b)
#   NOT                      pop a; push (not a)
#   CALL   (fn, argc)        pop argc args; push fn(*args)
#   JMP    target            unconditional jump to index
#   JMPF   target            pop a; jump to index if a is falsey
#   RET                      stop; top of stack is the result


_BINOPS = {
    ast.Add: "+", ast.Sub: "-", ast.Mult: "*", ast.Div: "/",
    ast.Mod: "%", ast.Pow: "**", ast.FloorDiv: "//",
}
_CMPOPS = {
    ast.Lt: "<", ast.LtE: "<=", ast.Gt: ">", ast.GtE: ">=",
    ast.Eq: "==", ast.NotEq: "!=",
}
_ALLOWED_CALLS = {"min", "max", "abs", "round"}


class CompileError(Exception):
    pass


class _Compiler:
    def __init__(self, params):
        self.params = set(params)
        self.code: list = []

    def emit(self, op, arg=None) -> int:
        self.code.append((op, arg))
        return len(self.code) - 1

    def compile_expr(self, node) -> None:
        if isinstance(node, ast.Expression):
            self.compile_expr(node.body)
        elif isinstance(node, ast.Constant):
            if not isinstance(node.value, (int, float, bool)):
                raise CompileError(f"unsupported constant {node.value!r}")
            self.emit("PUSH", node.value)
        elif isinstance(node, ast.Name):
            if node.id not in self.params:
                raise CompileError(f"unknown parameter {node.id!r}")
            self.emit("LOAD", node.id)
        elif isinstance(node, ast.BinOp) and type(node.op) in _BINOPS:
            self.compile_expr(node.left)
            self.compile_expr(node.right)
            self.emit("BINOP", _BINOPS[type(node.op)])
        elif isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
            self.emit("PUSH", 0)
            self.compile_expr(node.operand)
            self.emit("BINOP", "-")
        elif isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            self.compile_expr(node.operand)
            self.emit("NOT")
        elif isinstance(node, ast.Compare) and len(node.ops) == 1 and type(node.ops[0]) in _CMPOPS:
            self.compile_expr(node.left)
            self.compile_expr(node.comparators[0])
            self.emit("CMP", _CMPOPS[type(node.ops[0])])
        elif isinstance(node, ast.BoolOp):
            # Short-circuit and/or via jumps.
            self._compile_boolop(node)
        elif isinstance(node, ast.IfExp):
            self._compile_ifexp(node)
        elif isinstance(node, ast.Call):
            self._compile_call(node)
        else:
            raise CompileError(f"unsupported expression: {ast.dump(node)}")

    def _compile_boolop(self, node) -> None:
        # a and b and c  /  a or b or c, left-to-right short circuit.
        is_and = isinstance(node.op, ast.And)
        end_jumps = []
        for i, value in enumerate(node.values):
            self.compile_expr(value)
            if i < len(node.values) - 1:
                # Duplicate truthiness decision by jumping on it.
                # For `and`: if falsey, result is this value -> jump to end.
                # For `or`:  if truthy, result is this value -> jump to end.
                if is_and:
                    jmp = self.emit("JMPF_KEEP", None)
                else:
                    jmp = self.emit("JMPT_KEEP", None)
                end_jumps.append(jmp)
                self.emit("POP")
        end = len(self.code)
        for j in end_jumps:
            self.code[j] = (self.code[j][0], end)

    def _compile_ifexp(self, node) -> None:
        self.compile_expr(node.test)
        jmpf = self.emit("JMPF", None)
        self.compile_expr(node.body)
        jmp_end = self.emit("JMP", None)
        else_target = len(self.code)
        self.code[jmpf] = ("JMPF", else_target)
        self.compile_expr(node.orelse)
        end = len(self.code)
        self.code[jmp_end] = ("JMP", end)

    def _compile_call(self, node) -> None:
        if not isinstance(node.func, ast.Name) or node.func.id not in _ALLOWED_CALLS:
            raise CompileError("only min/max/abs/round calls are allowed")
        if node.keywords:
            raise CompileError("keyword arguments are not supported")
        for a in node.args:
            self.compile_expr(a)
        self.emit("CALL", (node.func.id, len(node.args)))


def compile_source(expr_source: str, params) -> list:
    """Compile a restricted Python expression into stack IR.

    `params` are the names the expression may read as inputs."""
    try:
        tree = ast.parse(expr_source.strip(), mode="eval")
    except SyntaxError as e:
        raise CompileError(f"could not parse expression: {e}") from e
    c = _Compiler(params)
    c.compile_expr(tree)
    c.emit("RET")
    return c.code
