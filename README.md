# re-engine

Personal reverse-engineering assistant. Loads a binary via radare2, disassembles
functions, asks a local Ollama model (qwen2.5-coder:3b) to explain them or
suggest byte-level patches, and applies patches with automatic backups.

Only use on binaries you own or are authorized to analyze.

## Setup
    python3 -m venv .venv && source .venv/bin/activate
    pip install -r requirements.txt

## Usage
    python -m re_engine.main info <binary>
    python -m re_engine.main functions <binary>
    python -m re_engine.main disasm func <binary> <offset>
    python -m re_engine.main analyze func <binary> <offset>
    python -m re_engine.main suggest <binary> <offset> "<goal>" [--apply]
    python -m re_engine.main nop <binary> <offset> <length>
    python -m re_engine.main patch <binary> <offset> <hex_bytes>
    python -m re_engine.main restore <binary>
    python -m re_engine.main tui <binary>
