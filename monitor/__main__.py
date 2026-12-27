import argparse

from .gcp import Project
from .server import Monitor, make_server


def main():
    parser = argparse.ArgumentParser(prog="python -m monitor",
                                     description="Watch the experiments in a Google Cloud project (read-only).")
    parser.add_argument("--project", required=True, help="Google Cloud project ID")
    parser.add_argument("--days", type=int, default=7, help="days of history to read (default: %(default)s)")
    parser.add_argument("--port", type=int, default=8090)
    parser.add_argument("--host", default="127.0.0.1",
                        help="address to listen on; the page has no login (default: %(default)s)")
    args = parser.parse_args()
    server = make_server(Monitor(Project(args.project, args.days)), args.host, args.port)
    print(f"Monitoring {args.project} at http://{args.host}:{args.port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
