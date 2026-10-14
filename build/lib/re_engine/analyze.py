"""Send disassembly to the local Ollama model and get a plain-English explanation."""
import argparse
import json
import urllib.request
import urllib.error
from re_engine.disasm import disassemble_function, format_instrs

MODEL_URL = "http://localhost:11434/v1/chat/completions"
MODEL_NAME = "qwen2.5-coder:3b"
MAX_CHARS = 8000


def explain_function(disasm_text: str, model_url: str = MODEL_URL, model_name: str = MODEL_NAME) -> str:
    text = disasm_text
    truncated = False
    if len(text) > MAX_CHARS:
        text = text[:MAX_CHARS]
        truncated = True

    prompt = (
        "You are a reverse engineering assistant. Explain what this x86-64 "
        "assembly function does, in plain terms. Point out any suspicious "
        "patterns (e.g. hardcoded credentials, network calls, anti-debug "
        "checks) if present.\n\n" + text
    )
    if truncated:
        prompt += "\n\n[disassembly truncated, function is longer than shown]"

    payload = {
        "model": model_name,
        "messages": [{"role": "user", "content": prompt}],
        "stream": False,
    }
    req = urllib.request.Request(
        model_url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=120) as resp:
            result = json.loads(resp.read().decode("utf-8"))
    except urllib.error.URLError as e:
        return f"ERROR: could not reach model server at {model_url}: {e}"
    except Exception as e:
        return f"ERROR: unexpected failure calling model: {e}"

    try:
        return result["choices"][0]["message"]["content"]
    except (KeyError, IndexError):
        return f"ERROR: unexpected response shape: {json.dumps(result)[:500]}"


def _main():
    parser = argparse.ArgumentParser(prog="analyze")
    sub = parser.add_subparsers(dest="cmd", required=True)

    func_p = sub.add_parser("func")
    func_p.add_argument("path")
    func_p.add_argument("offset")

    args = parser.parse_args()

    if args.cmd == "func":
        instrs = disassemble_function(args.path, args.offset)
        disasm_text = format_instrs(instrs)
        print("--- disassembly ---")
        print(disasm_text[:500], "..." if len(disasm_text) > 500 else "")
        print("\n--- AI explanation ---")
        print(explain_function(disasm_text))


if __name__ == "__main__":
    _main()
