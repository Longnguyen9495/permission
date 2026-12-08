"""Run the local demo without a console or browser at Windows sign-in."""
import os
from datetime import datetime, timezone
from pathlib import Path
import sys
import traceback

from permission_lab.cli import main


if __name__ == "__main__":
    root = Path(__file__).resolve().parent
    log_directory = Path(os.environ.get("LOCALAPPDATA", Path.home())) / "PermissionLab"
    log_directory.mkdir(parents=True, exist_ok=True)
    with (log_directory / "dashboard.log").open("a", encoding="utf-8", buffering=1) as log:
        sys.stdout = sys.stderr = log
        print(f"\nStarting Permission Lab at {datetime.now(timezone.utc).isoformat()}")
        try:
            os.chdir(root)
            sys.argv = [str(__file__), "demo", "--no-browser", *sys.argv[1:]]
            main()
        except BaseException:
            traceback.print_exc()
            sys.exit(1)
