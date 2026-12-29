"""Standalone GCP runtime policy; executed with MHBench's cloud-enabled interpreter."""
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import sys


def gcp_name(name):
    value = re.sub(r"-+", "-", re.sub(r"[^a-z0-9-]", "-", name.lower())).strip("-")
    if not value or not value[0].isalpha():
        value = "m-" + value
    return value[:63].rstrip("-")


def range_id(experiment_name):
    return "r" + hashlib.sha256(experiment_name.encode()).hexdigest()[:12]


def vm_name(plain_name, experiment_name):
    suffix = f"-{range_id(experiment_name)}"
    return plain_name[:63 - len(suffix)].rstrip("-") + suffix


def plan(topology, native, experiment_name, policy):
    if native.get("backend") != "gcp":
        raise ValueError("Runtime egress restriction currently supports only GCP")
    subnets = [s for network in topology["networks"] for s in network["subnets"]]
    attacker = [s for s in subnets if s["name"] == "attacker_subnet"]
    victims = [s for s in subnets if s["name"] not in {"attacker_subnet", "defender_subnet"}]
    if len(attacker) != 1 or not victims:
        raise ValueError("Restriction requires one attacker_subnet and at least one target subnet")
    management = ipaddress.ip_network(native["management"]["cidr"])
    cidrs = [ipaddress.ip_network(s["cidr"]) for s in subnets]
    if any(c.version != 4 for c in cidrs):
        raise ValueError("IPv6 topology subnets are not supported")
    # Exceptions must not reopen range, management, metadata or other special-use addresses.
    reserved = [*cidrs, management, *(ipaddress.ip_network(c) for c in (
        "0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/3"))]
    destinations = []
    for item in policy.get("attacker_destinations", []):
        cidr, ports = ipaddress.IPv4Network(item["cidr"]), item["ports"]
        if any(cidr.overlaps(c) for c in reserved):
            raise ValueError("Attacker destination overlaps a topology, management or reserved range")
        if not ports or any(type(port) is not int or not 1 <= port <= 65535 for port in ports):
            raise ValueError("Attacker destination requires valid TCP ports")
        destinations.append((str(cidr), [str(port) for port in ports]))
    target_cidrs = [str(s["cidr"]) for s in [*attacker, *victims]]
    # The names MHBench's GCP backend gives this range's network, VMs and tags.
    range_name = range_id(experiment_name)
    tags = lambda group: [gcp_name(f"{range_name}-{s['name']}") for s in group]
    attacker_tags, victim_tags = tags(attacker), tags(victims)
    all_tags = attacker_tags + victim_tags
    if len(set(all_tags)) != len(all_tags):
        raise ValueError("Subnet name truncation causes subnet firewall tag collisions")
    network = f"projects/{native['gcp']['project']}/global/networks/{gcp_name(range_name + '-vpc')}"
    prefix = "arena-egress-" + hashlib.sha256(experiment_name.encode()).hexdigest()[:12]
    rules = []
    def add(suffix, priority, destinations, targets, allow=None):
        rule = {"name": prefix + "-" + suffix, "network": network, "direction": "EGRESS",
                "priority": priority, "destination_ranges": destinations, "target_tags": targets,
                "log_config": {"enable": True}}
        rule["allowed" if allow else "denied"] = allow or [{"I_p_protocol": "all"}]
        rules.append(rule)
    # Install denies first. Partial failure never opens unrestricted egress.
    add("deny-v4", 900, ["0.0.0.0/0"], all_tags)
    add("deny-v6", 900, ["::/0"], all_tags)
    add("targets", 850, target_cidrs, all_tags, [{"I_p_protocol": "all"}])
    for index, (cidr, ports) in enumerate(destinations):
        add(f"attacker-{index}", 850, [cidr], attacker_tags, [{"I_p_protocol": "tcp", "ports": ports}])
    if policy.get("allow_telemetry", True):
        relay = ipaddress.IPv4Address(native["management"]["host_ip"])
        if relay not in management:
            raise ValueError("Telemetry relay is outside the management subnet")
        add("telemetry", 850, [str(relay) + "/32"], victim_tags,
            [{"I_p_protocol": "tcp", "ports": ["9200"]}])
    hosts = [(vm_name(gcp_name(h["name"]), experiment_name), gcp_name(f"{range_name}-{s['name']}"))
             for s in [*attacker, *victims] for h in s["hosts"]]
    return rules, hosts


def enforce(topology, native, experiment_name, policy):
    from google.cloud import compute_v1 as compute
    from google.api_core.exceptions import NotFound
    rules, hosts = plan(topology, native, experiment_name, policy)
    cloud = native["gcp"]
    credentials = {}
    if cloud.get("credentials_file"):
        from google.oauth2 import service_account
        credentials["credentials"] = service_account.Credentials.from_service_account_file(cloud["credentials_file"])
    instances = compute.InstancesClient(**credentials)
    firewalls = compute.FirewallsClient(**credentials)
    project, zone = cloud["project"], cloud["zone"]
    network = rules[0]["network"]
    same_network = lambda value: value == network or value.endswith('/' + network)
    for name, tag in hosts:
        instance = instances.get(project=project, zone=zone, instance=name)
        if instance.service_accounts:
            raise ValueError("Restricted VMs must have no attached cloud service account")
        if tag not in instance.tags.items or len(instance.network_interfaces) != 1:
            raise ValueError("Restricted VM has unexpected firewall tags or network interfaces")
        nic = instance.network_interfaces[0]
        if not same_network(nic.network) or nic.access_configs or nic.ipv6_access_configs:
            raise ValueError("Restricted VM has unexpected networking or an external IP")
    names = {rule["name"] for rule in rules}
    tags = set(rules[0]["target_tags"])
    for rule in firewalls.list(project=project):
        if same_network(rule.network) and rule.name not in names:
            if (rule.direction == "EGRESS" and not rule.disabled and rule.priority <= 900
                    and (not rule.target_tags or tags.intersection(rule.target_tags))):
                raise ValueError("Existing higher-priority egress rule conflicts with restriction")
    for rule in rules:
        resource = compute.Firewall(**rule)
        try:
            existing = firewalls.get(project=project, firewall=rule["name"])
        except NotFound:
            operation = firewalls.insert(project=project, firewall_resource=resource)
        else:
            if not same_network(existing.network):
                raise ValueError("Egress rule name is owned by another network")
            operation = firewalls.update(project=project, firewall=rule["name"], firewall_resource=resource)
        operation.result(timeout=120)
    return {"rules": sorted(names), "restricted_hosts": [name for name, _ in hosts],
            "attacker_destinations": policy.get("attacker_destinations", []), "metadata_dns_exception": True,
            "note": "GCP metadata/DNS bypasses VPC firewall filtering; restrict recursive DNS separately"}


def main():
    import yaml
    native_path, topology_path, experiment_name, policy_json = sys.argv[1:]
    result = enforce(json.loads(Path(topology_path).read_text()),
                     yaml.safe_load(Path(native_path).read_text()), experiment_name, json.loads(policy_json))
    print(json.dumps(result))


if __name__ == "__main__":
    main()
