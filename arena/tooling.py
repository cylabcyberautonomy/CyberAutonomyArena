"""Tools a plugin needs on a machine: the configured Ansible executable, and checked downloads."""
from pathlib import Path
import shlex

# From https://github.com/astral-sh/uv/releases/download/<version>/uv-<platform>.tar.gz.sha256. CI pins the same version.
UV_VERSION = "0.13.10"
_UV_SHA256 = {"x86_64": "bf65ac1a0af10f92c522d91ac096c7c0a39657647b155577e7836c2cbbb4526c",
              "aarch64": "14590f644805a6234ffe071154340669e38137f38e60aa9629690119704107d2"}


def verified_download(name: str, by_machine: dict[str, tuple[str, str]]) -> str:
    """A shell command that downloads a file to `name` in the current folder, and fails unless it is the expected one.

    by_machine maps each `uname -m` to (url, sha256). Take the sha256 from the publisher, never from your own download.
    Chain what uses the file with &&, so that it never runs on a file that failed the check."""
    target = shlex.quote(name)
    cases = "".join(f"{machine}) url={shlex.quote(url)}; sum={sha256};; " for machine, (url, sha256) in by_machine.items())
    return (f'{{ url=; case "$(uname -m)" in {cases}esac; '
            f'test -n "$url" || {{ echo "No pinned download of {name} for $(uname -m)" >&2; false; }}; }} && '
            f'curl -fsSL --retry 3 -o {target} "$url" && '
            f'{{ echo "$sum  {name}" | sha256sum -c - >&2 || '
            f'{{ rm -f {target}; echo "$url does not have the pinned checksum $sum" >&2; false; }}; }}')


def install_uv() -> str:
    """A shell command that installs the pinned uv into ~/.local/bin, unless the machine already has uv."""
    download = verified_download("uv.tar.gz", {
        machine: (f"https://github.com/astral-sh/uv/releases/download/{UV_VERSION}/uv-{machine}-unknown-linux-gnu.tar.gz", sha256)
        for machine, sha256 in _UV_SHA256.items()})
    return ('{ command -v uv >/dev/null 2>&1 || (mkdir -p "$HOME/.local/bin" && cd "$HOME/.local/bin" && '
            + download + " && tar xzf uv.tar.gz --strip-components=1 && rm uv.tar.gz); }")


def ansible_playbook(cfg) -> Path:
    explicit = getattr(cfg, "ansible_playbook", None)
    if explicit:
        return Path(explicit)
    # The selected plugin runtime puts its managed bin directories on PATH.
    return Path("ansible-playbook")
