#!/usr/bin/env python3
"""IMSeption testbed setup (PLMN, subscriber, SIM, EARFCN).

Same options as `imseption.py setup`; see `python3 setup.py --help`.
"""

import sys

from imseption import main

if __name__ == "__main__":
    sys.exit(main(["setup"] + sys.argv[1:]))
