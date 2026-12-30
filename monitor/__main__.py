import argparse
from pathlib import Path

from .gcp import Project
from .names import is_bucket
from .server import Monitor, is_local, make_server


PRICE_FILE = Path.home() / ".cache" / "arena-monitor" / "prices.json"   # public list prices only


def main():
    parser = argparse.ArgumentParser(prog="python -m monitor",
                                     description="Monitor the experiments in a Google Cloud project. The monitor is read-only without --allow-kill and --names-bucket.")
    parser.add_argument("--project", required=True, help="Google Cloud project ID")
    parser.add_argument("--days", type=int, default=14, help="days of history to read (default: %(default)s)")
    parser.add_argument("--port", type=int, default=8090)
    parser.add_argument("--host", default="127.0.0.1",
                        help="address to listen on; the page has no login (default: %(default)s)")
    parser.add_argument("--allow-kill", action="store_true",
                        help="permit the page to delete experiments with your gcloud login. All users of this machine can open the page")
    parser.add_argument("--names-bucket", metavar="BUCKET",
                        help="Cloud Storage bucket for the names that users add to experiments without a recorded submitter")
    args = parser.parse_args()
    if args.names_bucket and not is_bucket(args.names_bucket):
        parser.error("--names-bucket takes only the bucket's name, without gs:// or a path")
    if args.names_bucket and not is_local(args.host):
        parser.error("--names-bucket needs a local --host, because the page has no login")
    if args.allow_kill and not is_local(args.host):
        parser.error("--allow-kill needs a local --host, because the page has no login")
    server = make_server(Monitor(Project(args.project, args.days), args.allow_kill, args.names_bucket, PRICE_FILE), args.host, args.port)
    print(f"Monitoring {args.project} at http://{args.host}:{args.port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
