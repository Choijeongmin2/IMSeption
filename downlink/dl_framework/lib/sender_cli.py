"""Root-only entry point for the raw UDP MESSAGE sender."""

import argparse
import json

from .sender import send_plain


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--source-ip", required=True)
    parser.add_argument("--source-port", required=True, type=int)
    parser.add_argument("--destination-ip", required=True)
    parser.add_argument("--destination-port", required=True, type=int)
    parser.add_argument("--imsi", required=True)
    parser.add_argument("--body", default="test")
    parser.add_argument("--realm", default="imseption.invalid")
    parser.add_argument("--headers", default="[]")
    args = parser.parse_args(argv)
    result = send_plain(
        args.source_ip, args.source_port, args.destination_ip, args.destination_port,
        args.imsi, args.body, realm=args.realm, headers=json.loads(args.headers),
    )
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
