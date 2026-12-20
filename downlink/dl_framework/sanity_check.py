#!/usr/bin/env python3
"""IMSeption sanity check (unmutated registration and the expected IMS profile).

Same options as `imseption.py sanity`; see `python3 sanity_check.py --help`.
"""

import sys

from imseption import main

if __name__ == "__main__":
    sys.exit(main(["sanity"] + sys.argv[1:]))
