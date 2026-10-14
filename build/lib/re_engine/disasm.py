"""Pull disassembly out of a binary for one function or one byte range."""
import argparse
import json
import r2pipe
from re_engine.loader import open_binary


def _clean_op(op: dict) -> dict:
    opcode = op.get("opcode") or ""
    return {
        "offset": op.get("offset"),
        "mnemonic": op.get("mnemonic") or opcode.split(" ")[0] or "?",
        "operands": opcode.split(" ", 1)[1] if " " in opcode else "",
        "bytes": op.get("bytes") or "",
    }


def disassemble_function(path: str, offset) -> list:
    """Disassemble the function at `offset`. offset can be int or hex string."""
    r2 = open_binary(path)
    try:
        addr = offset if isinstance(offset, str) else hex(offset)
        r2.cmd(f"s {addr}")
        instrs = json.loads(r2.cmd("pdfj"))
        ops = instrs.get("ops", []) if instrs else []
        return [_clean_op(op) for op in ops if op.get("offset") is not None]
    finally:
        r2.quit()


def disassemble_range(path: str, start, end) -> list:
    """Disassemble raw bytes from start to end (both int or hex string)."""
    r2 = open_binary(path)
    try:
        start_addr = start if isinstance(start, str) else hex(start)
        end_val = int(end, 16) if isinstance(end, str) else end
        start_val = int(start_addr, 16)
        length = end_val - start_val
        r2.cmd(f"s {start_addr}")
        instrs = json.loads(r2.cmd(f"pDj {length}"))
        return [_clean_op(op) for op in (instrs or []) if op.get("offset") is not None]
    finally:
        r2.quit()


def format_instrs(instrs: list) -> str:
    """Pretty-print a list of instruction dicts as disasm text."""
    lines = []
    for ins in instrs:
        addr = ins["offset"]
        addr_str = hex(addr) if isinstance(addr, int) else str(addr)
        lines.append(f"{addr_str:<12} {ins['mnemonic']:<8} {ins['operands']}")
    return "\n".join(lines)


def _main():
    parser = argparse.ArgumentParser(prog="disasm")
    sub = parser.add_subparsers(dest="cmd", required=True)

    func_p = sub.add_parser("func")
    func_p.add_argument("path")
    func_p.add_argument("offset")

    range_p = sub.add_parser("range")
    range_p.add_argument("path")
    range_p.add_argument("start")
    range_p.add_argument("end")

    args = parser.parse_args()

    if args.cmd == "func":
        instrs = disassemble_function(args.path, args.offset)
        print(format_instrs(instrs))
    elif args.cmd == "range":
        instrs = disassemble_range(args.path, args.start, args.end)
        print(format_instrs(instrs))


if __name__ == "__main__":
    _main()
