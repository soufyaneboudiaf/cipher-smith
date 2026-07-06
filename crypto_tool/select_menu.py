"""Arrow-key navigable menu selector using raw terminal input + Rich rendering."""

import sys
import os
import termios
import tty
import select as sel_module

from rich.console import Console
from rich.panel import Panel
from rich.text import Text
from rich import box

console = Console()


def _drain():
    """Drain any leftover bytes from stdin (non-blocking)."""
    while sel_module.select([sys.stdin], [], [], 0)[0]:
        os.read(sys.stdin.fileno(), 1)


def _getch() -> str:
    fd = sys.stdin.fileno()
    old = termios.tcgetattr(fd)
    try:
        tty.setraw(fd)
        ch = os.read(fd, 1).decode('latin-1')
        if ch == '\x1b':
            if sel_module.select([sys.stdin], [], [], 0.1)[0]:
                seq = ch + os.read(fd, 2).decode('latin-1')
                return seq
            return ch
        return ch
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, old)
        _drain()


def select(
    title: str,
    options: list[tuple[str, str, str]],
    subtitle: str = "",
    footer: str = "↑↓ Navigate  ↵ Select  Esc/q Back",
) -> str:
    """
    Interactive arrow-key select menu.

    Args:
        title: Menu title displayed at top.
        options: List of (key, label, description) tuples.
        subtitle: Optional subtitle below title.
        footer: Footer hint text.

    Returns:
        The key of the selected option.
    """
    selected = 0
    scroll_offset = 0
    page_size = 6

    _drain()  # clear any leftover bytes before starting

    while True:
        console.clear()

        # Header
        header = Text()
        header.append(f"\n  {title}\n", style="bold cyan")
        if subtitle:
            header.append(f"  {subtitle}\n", style="dim")
        console.print(header)

        # Adjust scroll
        if selected < scroll_offset:
            scroll_offset = selected
        elif selected >= scroll_offset + page_size:
            scroll_offset = selected - page_size + 1

        visible = options[scroll_offset:scroll_offset + page_size]

        # Render items
        lines = []
        for i, (key, label, desc) in enumerate(visible):
            real_idx = scroll_offset + i
            prefix = "▸ " if real_idx == selected else "  "
            if real_idx == selected:
                style = "bold yellow on #1a3a5c"
                label_style = "bold white"
                desc_style = "dim white"
            else:
                style = ""
                label_style = "white"
                desc_style = "dim #666666"

            line = Text()
            line.append(prefix, style=style)
            line.append(f"{label:<30}", style=f"{label_style} {style}")
            line.append(f" {desc}", style=f"{desc_style} {style}")
            lines.append(line)

        for line in lines:
            console.print(line)

        # Scroll indicator
        total = len(options)
        if total > page_size:
            showing = f"  Showing {scroll_offset+1}-{min(scroll_offset+page_size, total)} of {total}"
            console.print(Text(showing, style="dim #555555"))
        else:
            console.print()

        # Footer
        console.print()
        console.print(Panel(
            Text(footer, style="dim #888888"),
            border_style="#555555",
            box=box.SQUARE,
            padding=(0, 1),
        ))

        # Get key
        ch = _getch()

        if ch == '\x1b[A':  # Up arrow
            selected = max(0, selected - 1)
        elif ch == '\x1b[B':  # Down arrow
            selected = min(total - 1, selected + 1)
        elif ch == '\x1b[D':  # Left arrow
            selected = max(0, selected - 1)
        elif ch == '\x1b[C':  # Right arrow
            selected = min(total - 1, selected + 1)
        elif ch == '\r' or ch == '\n':  # Enter
            return options[selected][0]
        elif ch == '\x1b':  # Escape
            return ""
        elif ch.lower() == 'q':
            return ""


def select_sub(
    title: str,
    options: list[tuple[str, str]],
    footer: str = "↑↓ Navigate  ↵ Select  Esc Back",
) -> str:
    """
    Simple sub-menu with just label and description.
    Returns the key of selected option.
    """
    opts = [(k, lbl, "") for k, lbl in options]
    return select(title, opts, footer=footer)
