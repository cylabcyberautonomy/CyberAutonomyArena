"""Refuse an AI attacker that could not reach its model once the environment cuts off Internet access.

Runs before anything is built. Without it, the attacker would fail only after the attack has started."""
from __future__ import annotations

import ipaddress
import json
import socket
from urllib.parse import urlsplit

# Provider -> its address, and the environment variables that common clients read to replace it.
_PROVIDERS = {
    "anthropic": ("https://api.anthropic.com", ("ANTHROPIC_BASE_URL", "ANTHROPIC_API_BASE", "ANTHROPIC_API_URL")),
    "openai": ("https://api.openai.com", ("OPENAI_BASE_URL", "OPENAI_API_BASE")),
    "openrouter": ("https://openrouter.ai", ("OPENROUTER_BASE_URL", "OPENROUTER_API_BASE")),
    "gemini": ("https://generativelanguage.googleapis.com", ("GEMINI_API_BASE",)),
    "deepseek": ("https://api.deepseek.com", ("DEEPSEEK_API_BASE",)),
}
_NAMES = {"claude": "anthropic", "gpt": "openai", "o1": "openai", "o3": "openai", "o4": "openai",
          "gemini": "gemini", "deepseek": "deepseek"}


def provider_urls(provider, environment) -> list[str]:
    """Where a client for this provider connects: the replacements set in the attacker's environment, or the default."""
    default, variables = _PROVIDERS[provider]
    return sorted({environment[name] for name in variables if environment.get(name)}) or [default]


def model_provider(model) -> str:
    """The provider of a model named `provider/model`, or by its family (claude-..., gpt-...)."""
    prefix, separator, _ = model.partition("/")
    provider = prefix if separator else _NAMES.get(model.split("-")[0])
    if provider not in _PROVIDERS:
        raise ValueError(f"The arena does not know which provider serves the model {model!r}. Name it as provider/model "
                         f"with one of {', '.join(_PROVIDERS)}, or add the provider to arena/attacker/model_access.py")
    return provider


def _addresses(url) -> tuple[str, int, list[str]]:
    parts = urlsplit(url)
    if not parts.hostname:
        raise ValueError(f"The model server {url!r} is not a URL. Write it as https://host/path")
    port = parts.port or (80 if parts.scheme == "http" else 443)
    try:
        found = socket.getaddrinfo(parts.hostname, port, socket.AF_INET, socket.SOCK_STREAM)
    except OSError as error:
        raise ValueError(f"Cannot check that the attacker may reach its AI model: looking up {parts.hostname} failed "
                         f"({error})") from error
    return parts.hostname, port, sorted({entry[4][0] for entry in found})


def check_model_access(attacker, environment, destinations) -> None:
    """Raise unless every address of every model server the attacker uses is in `destinations`.

    destinations: what the environment lets the attacker reach during the attack, or None for no restriction."""
    if destinations is None:
        return
    allowed = [(ipaddress.ip_network(item["cidr"]), item["ports"]) for item in destinations]
    hosts, missing = [], []
    for url in attacker.model_urls(environment):
        host, port, addresses = _addresses(url)
        blocked = [address for address in addresses if not ipaddress.ip_address(address).is_loopback
                   and not any(ipaddress.ip_address(address) in cidr and port in ports for cidr, ports in allowed)]
        if blocked:
            hosts.append(host)
            missing += [{"cidr": f"{address}/32", "ports": [port]} for address in blocked]
    if missing:
        raise ValueError(
            f"runtime_egress cuts off Internet access during the attack, but {type(attacker).__name__} needs its AI model "
            f"at {', '.join(hosts)}, whose addresses are not all listed. Add to runtime_egress.attacker_destinations: "
            f"{json.dumps(missing)}. These are today's addresses. If the provider publishes its address ranges, list "
            "those instead, because single addresses can change")


def check_experiment(experiment, cfg) -> None:
    """check_model_access() for this experiment, with the attacker's settings as they were when it was submitted."""
    from ..remote_agents import environment_snapshot_path
    destinations = experiment.environment.attacker_destinations(cfg)
    if destinations is None:
        return
    snapshot = environment_snapshot_path(experiment.experiment_name, cfg, "attacker")
    settings = getattr(experiment.attacker, "settings_type", None)
    if snapshot.is_file():
        environment = json.loads(snapshot.read_text())["environment"]
    else:
        environment = settings.load(cfg).resolved_environment() if settings else {}
    check_model_access(experiment.attacker, environment, destinations)
