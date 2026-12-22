"""Compare a policy with one zone of a host and list the changes that would make them match.

Nothing is changed here. Every step is an ordinary change that the administrator stages
and confirms. A policy that firewalld ports, services and source rules cannot express
exactly gets no steps at all, because applying half of it could be less safe than none.
"""
from __future__ import annotations

import re
from ipaddress import ip_network

from .engine import analyze_policy
from .models import Action, FirewallPolicy, FirewallRule

_SOURCE_RULE = re.compile(r'rule family="ipv[46]" source address="([^"]+)" port port="([0-9-]+)" '
                          r'protocol="(tcp|udp)" accept')
# Zone settings that can let traffic in and that a policy does not describe.
_UNMANAGED = ("protocols", "source-ports", "forward-ports")


def preview(policy: FirewallPolicy, state: dict[str, list[str]], zone: str, ssh_port: int) -> dict:
    if f"permanent/{zone}/target" not in state:
        raise ValueError(f"The host has no zone {zone}")
    analysis = analyze_policy(policy)
    blockers = [f"{issue.rule_id}: {issue.message}" for issue in analysis.issues if issue.severity == "error"]
    warnings = [f"{issue.rule_id + ': ' if issue.rule_id else ''}{issue.message}"
                for issue in analysis.issues if issue.severity != "error"]
    rules = [rule for rule in analysis.normalized_rules if rule.enabled]
    blockers += _not_expressible(policy, rules)
    if "ACCEPT" in state[f"permanent/{zone}/target"] + state.get(f"runtime/{zone}/target", []):
        blockers.append(f"Zone {zone} accepts everything by default; change its target on the host first")
    wanted, family_blockers = _wanted(rules)
    blockers += family_blockers

    present, kept = {}, []
    for scope in ("runtime", "permanent"):
        for setting, parse in (("services", _service), ("ports", _port), ("rich rules", _source_port)):
            for entry in state.get(f"{scope}/{zone}/{setting}", []):
                target = parse(entry)
                if target is None:
                    kept.append(f"Rich rule stays: {entry}")
                else:
                    present.setdefault(_key(target), (target, set()))[1].add(scope)
        for setting in _UNMANAGED:
            kept += [f"{setting} stays: {entry}" for entry in state.get(f"{scope}/{zone}/{setting}", [])]

    removed = []
    for key, (target, _scopes) in sorted(present.items(), key=lambda item: str(item[0])):
        if key in wanted:
            continue
        if _covers_ssh(target, ssh_port):
            kept.append(f"{_name(target)} stays: NixFence never removes access to its SSH port")
        else:
            removed.append(target)
    missing = [target for key, target in sorted(wanted.items(), key=lambda item: str(item[0]))
               if len(present.get(key, (None, ()))[1]) < 2]
    # firewalld would not add a port inside an open range, so those ranges go first.
    late = [target for target in missing if any(_overlap(target, other) for other in removed)]
    steps = ([{**target, "allow": True} for target in missing if target not in late]
             + [{**target, "allow": False} for target in removed]
             + [{**target, "allow": True} for target in late])
    return {"policy": policy.name, "zone": zone, "blockers": blockers, "warnings": warnings,
            "kept": sorted(set(kept)), "steps": [] if blockers else [{"zone": zone, **step} for step in steps]}


def _not_expressible(policy: FirewallPolicy, rules: list[FirewallRule]) -> list[str]:
    found = []
    if policy.default_input_action == Action.ACCEPT:
        found.append("A policy that accepts everything by default cannot be applied")
    for index, rule in enumerate(rules):
        if rule.direction != "input":
            found.append(f"{rule.id}: output rules are not supported")
        elif rule.destination_port is None:
            found.append(f"{rule.id}: ICMP rules are not supported")
        elif rule.action != Action.ACCEPT:
            # Everything not accepted is refused anyway, unless a later rule accepts part of it.
            for later in rules[index + 1:]:
                if (later.action == Action.ACCEPT and later.direction == rule.direction
                        and (later.protocol, later.destination_port) == (rule.protocol, rule.destination_port)
                        and ip_network(later.source).overlaps(ip_network(rule.source))):
                    found.append(f"{rule.id}: exceptions to {later.id} are not supported")
    return found


def _wanted(rules: list[FirewallRule]) -> tuple[dict, list[str]]:
    wanted, everyone = {}, {}
    for rule in rules:
        if rule.action != Action.ACCEPT or rule.destination_port is None or rule.direction != "input":
            continue
        network = ip_network(rule.source)
        target = {"port": rule.destination_port, "protocol": rule.protocol.value}
        if network.prefixlen == 0:
            everyone.setdefault(_key(target), (target, rule.id, set()))[2].add(network.version)
        else:
            target["source"] = str(network)
            wanted[_key(target)] = target
    blockers = []
    for key, (target, rule_id, versions) in everyone.items():
        wanted[key] = target
        if len(versions) == 1:
            blockers.append(f"{rule_id}: firewalld opens a port for IPv4 and IPv6 together; "
                            "add the same rule for 0.0.0.0/0 and ::/0")
    return wanted, blockers


def _key(target: dict) -> tuple:
    return tuple(target.get(name) for name in ("service", "port", "port_end", "protocol", "source"))


def _name(target: dict) -> str:
    if "service" in target:
        return f"Service {target['service']}"
    ports = f"{target['port']}-{target['port_end']}" if "port_end" in target else target["port"]
    return f"Port {ports}/{target['protocol']}" + (f" from {target['source']}" if "source" in target else "")


def _service(entry: str) -> dict:
    return {"service": entry}


def _port(entry: str) -> dict | None:
    ports, _, protocol = entry.partition("/")
    first, _, last = ports.partition("-")
    if protocol not in ("tcp", "udp"):
        return None
    return {"port": int(first), **({"port_end": int(last)} if last else {}), "protocol": protocol}


def _source_port(entry: str) -> dict | None:
    found = _SOURCE_RULE.fullmatch(entry)
    return {**_port(f"{found[2]}/{found[3]}"), "source": found[1]} if found else None


def _span(target: dict) -> tuple[int, int]:
    return target["port"], target.get("port_end", target["port"])


def _covers_ssh(target: dict, ssh_port: int) -> bool:
    if "service" in target:
        return target["service"] == "ssh"
    first, last = _span(target)
    return target["protocol"] == "tcp" and first <= ssh_port <= last


def _overlap(one: dict, other: dict) -> bool:
    """Whether both are plain port entries that share a port."""
    if "service" in other or "source" in one or "source" in other or one["protocol"] != other["protocol"]:
        return False
    return _span(one)[0] <= _span(other)[1] and _span(other)[0] <= _span(one)[1]
