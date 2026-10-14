"""Open a binary with radare2 and pull basic metadata out of it."""
import argparse
import json
import r2pipe


def open_binary(path: str):
    """Open a binary, run auto-analysis, return the r2pipe handle."""
    r2 = r2pipe.open(path)
    r2.cmd("aaa")  # analyze all: functions, xrefs, strings
    return r2


def get_info(path: str) -> dict:
    """Return arch, bits, file type, entry point, stripped flag, imports, exports."""
    r2 = open_binary(path)
    try:
        info = json.loads(r2.cmd("ij"))  # info json
        bin_info = info.get("bin", {})
        imports = json.loads(r2.cmd("iij"))  # imports json
        exports = json.loads(r2.cmd("iEj"))  # exports json
        return {
            "arch": bin_info.get("arch"),
            "bits": bin_info.get("bits"),
            "file_type": bin_info.get("bintype"),
            "entry_point": bin_info.get("baddr"),
            "stripped": bin_info.get("stripped", False),
            "imports": [i.get("name") for i in imports],
            "exports": [e.get("name") for e in exports],
        }
    finally:
        r2.quit()


def list_functions(path: str) -> list:
    """Return [{name, offset, size}] for every function r2 found."""
    r2 = open_binary(path)
    try:
        funcs = json.loads(r2.cmd("aflj"))  # analyze functions list json
        return [
            {"name": f.get("name"), "offset": f.get("offset"), "size": f.get("size")}
            for f in funcs
        ]
    finally:
        r2.quit()


def _main():
    parser = argparse.ArgumentParser(prog="loader")
    sub = parser.add_subparsers(dest="cmd", required=True)

    info_p = sub.add_parser("info")
    info_p.add_argument("path")

    func_p = sub.add_parser("functions")
    func_p.add_argument("path")

    args = parser.parse_args()

    if args.cmd == "info":
        print(json.dumps(get_info(args.path), indent=2))
    elif args.cmd == "functions":
        for f in list_functions(args.path):
            print(f"{f['offset']:#010x}  {f['size']:>6}  {f['name']}")


if __name__ == "__main__":
    _main()
