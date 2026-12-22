import json
from pathlib import Path

import pytest

from nixfence.models import FirewallPolicy
from nixfence.plan import preview

EXAMPLE = json.loads((Path(__file__).parents[1] / "examples" / "policies" / "web-prod.json").read_text("utf-8"))


def rule(ident, port, source="10.0.0.0/8", priority=10, **extra):
    return {"id": ident, "priority": priority, "source": source, "protocol": "tcp", "destination_port": port,
            "action": "ACCEPT", **extra}


def plan(rules, state=None, **policy):
    zone = {"target": ["default"], **(state or {})}
    both = {f"{scope}/public/{key}": value for scope in ("runtime", "permanent") for key, value in zone.items()}
    data = FirewallPolicy.model_validate({"name": "test", "rules": rules, **policy})
    return preview(data, both, "public", 22)


def steps(out):
    return [("+" if step["allow"] else "-") + str(step.get("service") or step["port"]) + (
        f"-{step['port_end']}" if "port_end" in step else "") + (f" {step['source']}" if "source" in step else "")
        for step in out["steps"]]


def test_opens_first_and_keeps_ssh():
    source = 'rule family="ipv4" source address="10.0.0.0/8" port port="{}" protocol="tcp" accept'
    out = plan([rule("db", 5432), rule("web4", 443, "0.0.0.0/0", 20), rule("web6", 443, "::/0", 21)],
               {"services": ["cockpit", "ssh"], "ports": ["80/tcp", "20-30/tcp"],
                "rich rules": [source.format(5432), source.format(3306), 'rule service name="ftp" reject'],
                "forward-ports": ["port=81:proto=tcp:toport=8081:toaddr="]})
    assert out["blockers"] == []
    assert steps(out) == ["+443", "-cockpit", "-3306 10.0.0.0/8", "-80"]
    assert len(out["kept"]) == 4 and any("Service ssh" in item for item in out["kept"])


def test_range_is_closed_before_a_port_inside_it_is_opened():
    rules = [rule("a", 8005, "0.0.0.0/0"), rule("b", 8005, "::/0", 11)]
    assert steps(plan(rules, {"ports": ["8000-8010/tcp"]})) == ["-8000-8010", "+8005"]


def test_rule_that_would_vanish_on_reboot_is_a_step():
    data = FirewallPolicy.model_validate({"name": "test", "rules": []})
    out = preview(data, {"permanent/public/target": ["default"], "runtime/public/services": ["https"]}, "public", 22)
    assert steps(out) == ["-https"]


@pytest.mark.parametrize("rules,policy,message", [
    ([rule("a", 443, "0.0.0.0/0")], {}, "IPv4 and IPv6 together"),
    ([rule("a", 443, direction="output")], {}, "output"),
    ([{**rule("a", None), "protocol": "icmp"}], {}, "ICMP"),
    ([rule("a", 443), rule("a", 80, priority=11)], {}, "unique"),
    ([rule("no", 443, "10.1.0.0/16", 5, action="DROP"), rule("a", 443)], {}, "exceptions to a"),
    ([], {"default_input_action": "ACCEPT"}, "by default"),
])
def test_no_steps_for_what_cannot_be_expressed(rules, policy, message):
    out = plan(rules, {"services": ["cockpit"]}, **policy)
    assert out["steps"] == [] and any(message in blocker for blocker in out["blockers"])


def test_open_zone_is_a_blocker():
    out = plan([], {"target": ["ACCEPT"], "services": ["https"]})
    assert out["steps"] == [] and "accepts everything" in out["blockers"][0]


def test_example_policy_can_be_applied_step_by_step(enrolled):
    client, _db, fake, headers, host_id = enrolled
    fake.rules["service"] = {False: {"ssh", "https"}, True: {"ssh", "https"}}
    base = f"/api/v1/hosts/{host_id}"

    def current():
        out = client.post(f"{base}/policy/preview", headers=headers, json={"zone": "public", "policy": EXAMPLE})
        assert out.status_code == 200, out.text
        assert out.json()["blockers"] == []
        return out.json()["steps"]

    assert len(current()) == 3  # SSH and HTTPS for their networks, and no HTTPS for everyone
    for left in (2, 1, 0):
        step = current()[0]
        out = client.post(f"{base}/changes/{'service' if 'service' in step else 'firewall'}", headers=headers, json=step)
        assert out.status_code == 200, out.text
        blocked = client.post(f"{base}/policy/preview", headers=headers, json={"zone": "public", "policy": EXAMPLE})
        assert blocked.status_code == 409
        client.post(f"/api/v1/operations/{out.json()['id']}/confirm", headers=headers)
        assert len(current()) == left
    assert fake.rules["service"][True] == {"ssh"} and len(fake.rules["rich-rule"][True]) == 2


def test_preview_needs_a_known_zone_and_changes_nothing(enrolled):
    client, _db, fake, headers, host_id = enrolled
    path = f"/api/v1/hosts/{host_id}/policy/preview"
    assert client.post(path, headers=headers, json={"zone": "nope", "policy": EXAMPLE}).status_code == 409
    fake.calls.clear()
    assert client.post(path, headers=headers, json={"zone": "public", "policy": EXAMPLE}).status_code == 200
    assert not [call for call in fake.calls if any(arg.startswith(("--add", "--remove")) for arg in call)]
