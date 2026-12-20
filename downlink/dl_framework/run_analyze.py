#!/usr/bin/env python3
"""IMSeption Re-run the oracle over a saved run directory (no hardware needed).

Same options as `imseption.py analyze`; see `python3 run_analyze.py --help`.
"""

import sys

from imseption import main

if __name__ == "__main__":
    sys.exit(main(["analyze"] + sys.argv[1:]))
