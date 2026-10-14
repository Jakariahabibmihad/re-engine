"""Single entry point: om <command> ..."""
import sys


def main():
    if len(sys.argv) < 2:
        print("Usage: om <info|functions|disasm|analyze|suggest|patch|nop|restore> ...")
        sys.exit(1)

    cmd = sys.argv[1]
    sys.argv = [sys.argv[0]] + sys.argv[2:]  # strip our own subcommand name

    if cmd == "info":
        from re_engine.loader import _main as m
        sys.argv.insert(1, "info")
        m()
    elif cmd == "functions":
        from re_engine.loader import _main as m
        sys.argv.insert(1, "functions")
        m()
    elif cmd == "disasm":
        from re_engine.disasm import _main as m
        m()
    elif cmd == "analyze":
        from re_engine.analyze import _main as m
        m()
    elif cmd == "suggest":
        from re_engine.suggest import _main as m
        m()
    elif cmd == "patch":
        from re_engine.patcher import _main as m
        sys.argv.insert(1, "write")
        m()
    elif cmd == "nop":
        from re_engine.patcher import _main as m
        sys.argv.insert(1, "nop")
        m()
    elif cmd == "restore":
        from re_engine.patcher import _main as m
        sys.argv.insert(1, "restore")
        m()
    elif cmd == "tui":
        from re_engine.tui import run
        run()
    else:
        print(f"Unknown command: {cmd}")
        sys.exit(1)


if __name__ == "__main__":
    main()
