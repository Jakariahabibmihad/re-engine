"""Ask the local model to propose a byte-level patch for a stated goal."""
import argparse
import json
import re
import urllib.request
from re_engine.disasm import disassemble_function, format_instrs
from re_engine.patcher import patch_bytes

MODEL_URL = "http://localhost:11434/v1/chat/completions"
MODEL_NAME = "qwen2.5-coder:3b"


def _extract_json(text: str) -> dict:
    """Pull the first {...} block out of model output and parse it."""
    match = re.search(r"\{.*\}", text, re.DOTALL)
    if not match:
        raise ValueError("No JSON object found in model output")
    return json.loads(match.group(0))


def suggest_patch(disasm_text: str, goal: str, model_url: str = MODEL_URL, model_name: str = MODEL_NAME) -> dict:
    """Ask the model for a patch. Returns dict with offset, original_bytes, new_bytes, explanation."""
    prompt = (
        "You are a reverse engineering assistant. Given this x86-64 disassembly "
        f"and a goal, propose a byte-level patch to achieve the goal.\n\n"
        f"GOAL: {goal}\n\nDISASSEMBLY:\n{disasm_text}\n\n"
        "Reply with ONLY a JSON object, no other text, in exactly this form:\n"
        '{"offset": "0xADDR", "original_bytes": "hex", "new_bytes": "hex", "explanation": "why"}\n'
        "original_bytes and new_bytes must be the same length in hex characters, "
        "since this patcher cannot change instruction lengths."
    )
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
    with urllib.request.urlopen(req, timeout=120) as resp:
        result = json.loads(resp.read().decode("utf-8"))
    raw = result["choices"][0]["message"]["content"]

    try:
        suggestion = _extract_json(raw)
    except (ValueError, json.JSONDecodeError) as e:
        print("--- Could not parse model output as JSON ---")
        print(raw)
        raise e

    orig = suggestion.get("original_bytes", "")
    new = suggestion.get("new_bytes", "")
    if len(orig) != len(new):
        print("--- Rejected: original_bytes and new_bytes differ in length ---")
        print(raw)
        raise ValueError("Length mismatch between original_bytes and new_bytes")

    return suggestion


def _main():
    parser = argparse.ArgumentParser(prog="suggest")
    parser.add_argument("path")
    parser.add_argument("offset")
    parser.add_argument("goal")
    parser.add_argument("--apply", action="store_true")

    args = parser.parse_args()

    instrs = disassemble_function(args.path, args.offset)
    disasm_text = format_instrs(instrs)

    suggestion = suggest_patch(disasm_text, args.goal)
    print(json.dumps(suggestion, indent=2))

    if args.apply:
        patch_bytes(args.path, suggestion["offset"], suggestion["new_bytes"])


if __name__ == "__main__":
    _main()
