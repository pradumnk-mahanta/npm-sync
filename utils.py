import os
import sys
from datetime import datetime
from colorama import Fore, Style, init as _init_colorama

# Initialize colorama; allow stripping colors if NO_COLOR env var is set
_no_color = os.environ.get('NO_COLOR', '').lower() in ('1', 'true', 'yes')
_init_colorama(strip=_no_color, autoreset=True)

# Log levels
LEVELS = {
    'debug': 10,
    'info': 20,
    'warn': 30,
    'warning': 30,
    'error': 40,
}

_current_level = LEVELS.get(os.environ.get('LOG_LEVEL', 'info').lower(), 20)

def set_log_level(level: str):
    """Set the active logging threshold ('debug', 'info', 'warning', 'error')."""
    global _current_level
    if level and level.lower() in LEVELS:
        _current_level = LEVELS[level.lower()]

def _timestamp() -> str:
    """Return formatted timestamp for Docker log visibility."""
    return f"[{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}]"

def debug(msg: str):
    if _current_level <= 10:
        print(f"{_timestamp()} {Fore.LIGHTBLACK_EX}[DEBUG]{Style.RESET_ALL} {msg}", flush=True)

def info(msg: str):
    if _current_level <= 20:
        print(f"{_timestamp()} {Fore.CYAN}[INFO]{Style.RESET_ALL} {msg}", flush=True)

def success(msg: str):
    if _current_level <= 20:
        print(f"{_timestamp()} {Fore.GREEN}[OK]{Style.RESET_ALL} {msg}", flush=True)

def warn(msg: str):
    if _current_level <= 30:
        print(f"{_timestamp()} {Fore.YELLOW}[WARN]{Style.RESET_ALL} {msg}", flush=True)

def error(msg: str):
    if _current_level <= 40:
        print(f"{_timestamp()} {Fore.RED}[ERR]{Style.RESET_ALL} {msg}", file=sys.stderr, flush=True)

def action_added(msg: str):
    if _current_level <= 20:
        print(f"{_timestamp()} {Fore.GREEN}+ ADDED:{Style.RESET_ALL} {msg}", flush=True)

def action_updated(msg: str):
    if _current_level <= 20:
        print(f"{_timestamp()} {Fore.BLUE}~ UPDATED:{Style.RESET_ALL} {msg}", flush=True)

def action_deleted(msg: str):
    if _current_level <= 20:
        print(f"{_timestamp()} {Fore.RED}- DELETED:{Style.RESET_ALL} {msg}", flush=True)
