"""Load a staged dotenv file as data before starting a plugin command on its VM."""
import os
import sys

from dotenv import dotenv_values


def main():
    path, command = sys.argv[1:]
    environment = dict(os.environ)
    environment.update({key: value for key, value in dotenv_values(path, interpolate=False).items()
                        if value is not None})
    os.execvpe("/bin/sh", ["sh", "-c", command], environment)


if __name__ == "__main__":
    main()
