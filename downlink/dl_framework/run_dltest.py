#!/usr/bin/env python3
"""IMSeption downlink testing: run a suite or case, and bring the core up and down.

    python3 run_dltest.py --suite suites/minimum.yaml   # run a suite against the handset
    python3 run_dltest.py --case-id 200_before_401 --suite suites/minimum.yaml
    python3 run_dltest.py core up                       # start the core network
    python3 run_dltest.py core down                     # stop it (also stops the RAN node)
    python3 run_dltest.py core status                   # containers and Diameter peers

Without `core`, the options are those of `imseption.py downlink`; see `--help`.
"""

import sys

from imseption import main

if __name__ == "__main__":
    argv = sys.argv[1:]
    # `core` keeps the testbed's lifecycle next to the runs it serves; everything else is a run.
    # `core` may follow global options, as in `--rat sa core down`.
    is_core = "core" in argv and argv[argv.index("core") + 1:argv.index("core") + 2] in (["up"], ["down"], ["status"])
    command = argv if is_core else ["downlink"] + argv
    sys.exit(main(command))
