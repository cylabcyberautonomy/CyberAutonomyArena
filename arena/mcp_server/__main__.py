"""Start the stdio MCP bridge; keep the Arena manager running separately."""
import argparse
import os


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--api-url", default=os.environ.get("ARENA_API_URL", "http://127.0.0.1:8000"))
    args = parser.parse_args()
    from .client import ArenaClient
    from .server import create_server
    create_server(ArenaClient(args.api_url)).run(transport="stdio")


if __name__ == "__main__":
    main()
