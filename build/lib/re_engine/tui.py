"""Minimal TUI: pick a function, see its disassembly, ask the AI about it."""
from textual.app import App, ComposeResult
from textual.containers import Horizontal, Vertical
from textual.widgets import Header, Footer, ListView, ListItem, Label, TextArea, Input, Static
from textual.binding import Binding

from re_engine.loader import list_functions
from re_engine.disasm import disassemble_function, format_instrs
from re_engine.analyze import explain_function


class REApp(App):
    CSS = """
    Horizontal { height: 1fr; }
    #funclist { width: 25%; border: solid grey; }
    #disasm { width: 45%; border: solid grey; }
    #chat { width: 30%; border: solid grey; }
    #chat_log { height: 1fr; }
    """
    BINDINGS = [Binding("q", "quit", "Quit")]

    def __init__(self, path: str):
        super().__init__()
        self.path = path
        self.current_offset = None

    def compose(self) -> ComposeResult:
        yield Header()
        with Horizontal():
            with Vertical(id="funclist"):
                yield Label(f"Functions: {self.path}")
                yield ListView(id="func_list_view")
            with Vertical(id="disasm"):
                yield Label("Disassembly")
                yield TextArea(id="disasm_view", read_only=True)
            with Vertical(id="chat"):
                yield Label("Ask the AI")
                yield Static("", id="chat_log")
                yield Input(placeholder="Type a question, Enter to send", id="chat_input")
        yield Footer()

    def on_mount(self) -> None:
        funcs = list_functions(self.path)
        funcs.sort(key=lambda f: f.get("size") or 0, reverse=True)
        lv = self.query_one("#func_list_view", ListView)
        self._funcs = funcs[:50]  # cap the list for usability
        for f in self._funcs:
            lv.append(ListItem(Label(f"{f['offset']:#x}  {f['name']}")))

    def on_list_view_selected(self, event: ListView.Selected) -> None:
        idx = event.list_view.index
        if idx is None or idx >= len(self._funcs):
            return
        func = self._funcs[idx]
        self.current_offset = func["offset"]
        instrs = disassemble_function(self.path, func["offset"])
        text = format_instrs(instrs)
        self.query_one("#disasm_view", TextArea).text = text

    def on_input_submitted(self, event: Input.Submitted) -> None:
        question = event.value
        event.input.value = ""
        log = self.query_one("#chat_log", Static)
        if self.current_offset is None:
            log.update("Pick a function first.")
            return
        log.update("Thinking...")
        instrs = disassemble_function(self.path, self.current_offset)
        disasm_text = format_instrs(instrs)
        answer = explain_function(disasm_text + f"\n\nUser question: {question}")
        log.update(answer)


def run(path: str = None):
    import sys
    target = path or (sys.argv[1] if len(sys.argv) > 1 else None)
    if not target:
        print("Usage: python -m re_engine.tui <binary_path>")
        sys.exit(1)
    REApp(target).run()


if __name__ == "__main__":
    run()
