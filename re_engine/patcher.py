"""Apply byte-level patches to a binary, with backup and confirmation."""
import argparse
import os
import shutil
import r2pipe


def _backup_if_needed(path: str) -> str:
    """Create path+'.bak' once, never overwrite an existing backup."""
    bak = path + ".bak"
    if not os.path.exists(bak):
        shutil.copy2(path, bak)
    return bak


def read_bytes(path: str, offset, length: int) -> str:
    """Read `length` bytes at offset, return as hex string (no 0x, no spaces)."""
    addr = offset if isinstance(offset, str) else hex(offset)
    r2 = r2pipe.open(path)
    try:
        r2.cmd(f"s {addr}")
        hexdump = r2.cmd(f"p8 {length}").strip()
        return hexdump
    finally:
        r2.quit()


def patch_bytes(path: str, offset, new_bytes_hex: str, confirm: bool = True) -> bool:
    """Write new_bytes_hex (hex string) at offset. Backs up first. Returns True if written."""
    addr = offset if isinstance(offset, str) else hex(offset)
    length = len(new_bytes_hex) // 2
    old_bytes_hex = read_bytes(path, offset, length)

    print(f"Target: {path}")
    print(f"Offset: {addr}")
    print(f"Old bytes: {old_bytes_hex}")
    print(f"New bytes: {new_bytes_hex}")

    if confirm:
        answer = input("Apply this patch? [y/N] ").strip().lower()
        if answer != "y":
            print("Aborted, no changes made.")
            return False

    _backup_if_needed(path)

    r2 = r2pipe.open(path, flags=["-w"])
    try:
        r2.cmd(f"s {addr}")
        r2.cmd(f"wx {new_bytes_hex}")
    finally:
        r2.quit()

    print("Patch applied. Backup at", path + ".bak")
    return True


def nop_range(path: str, offset, length: int, confirm: bool = True) -> bool:
    """Fill `length` bytes at offset with x86 NOP (0x90)."""
    nop_hex = "90" * length
    return patch_bytes(path, offset, nop_hex, confirm=confirm)


def restore_backup(path: str) -> bool:
    """Restore path from path+'.bak' if it exists."""
    bak = path + ".bak"
    if not os.path.exists(bak):
        print("No backup found at", bak)
        return False
    shutil.copy2(bak, path)
    print("Restored", path, "from backup.")
    return True


def _main():
    parser = argparse.ArgumentParser(prog="patcher")
    sub = parser.add_subparsers(dest="cmd", required=True)

    write_p = sub.add_parser("write")
    write_p.add_argument("path")
    write_p.add_argument("offset")
    write_p.add_argument("hex_bytes")
    write_p.add_argument("--yes", action="store_true")

    nop_p = sub.add_parser("nop")
    nop_p.add_argument("path")
    nop_p.add_argument("offset")
    nop_p.add_argument("length", type=int)
    nop_p.add_argument("--yes", action="store_true")

    restore_p = sub.add_parser("restore")
    restore_p.add_argument("path")

    args = parser.parse_args()

    if args.cmd == "write":
        patch_bytes(args.path, args.offset, args.hex_bytes, confirm=not args.yes)
    elif args.cmd == "nop":
        nop_range(args.path, args.offset, args.length, confirm=not args.yes)
    elif args.cmd == "restore":
        restore_backup(args.path)


if __name__ == "__main__":
    _main()
