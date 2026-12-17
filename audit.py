"""Compare a declared guest Wi-Fi design with explicit isolation expectations."""

import argparse
import ipaddress
import json
from pathlib import Path
import sys


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def fields(row, expected, name):
    if not isinstance(row, dict) or set(row) != set(expected.split()):
        raise ValueError(f"{name} requires these exact fields: {expected}")


def identifier(value, label):
    if not isinstance(value, str) or not value.strip() or value != value.strip():
        raise ValueError(f"{label} must be a nonempty string without surrounding spaces")
    return value


def rows(value, label):
    if not isinstance(value, list):
        raise ValueError(f"{label} must be a list")
    return value


def unique(result, key, value, label):
    if key in result:
        raise ValueError(f"duplicate {label}: {key!r}")
    result[key] = value


def design(data):
    fields(data, "segments ssids allowed_flows", "design")
    segments, ssids, allowed = {}, {}, {}
    for row in rows(data["segments"], "segments"):
        fields(row, "name vlan subnet zone", "segment")
        name = identifier(row["name"], "segment name")
        zone, vlan = row["zone"], row["vlan"]
        if zone not in ("guest", "trusted", "guest-services", "management"):
            raise ValueError(f"invalid zone on {name}")
        if type(vlan) is not int or not 1 <= vlan <= 4094:
            raise ValueError(f"invalid VLAN on {name}")
        subnet = ipaddress.ip_network(identifier(row["subnet"], "subnet"))
        unique(segments, name, (vlan, subnet, zone), "segment")
    for row in rows(data["ssids"], "ssids"):
        fields(row, "name audience segment client_isolation", "SSID")
        name = identifier(row["name"], "SSID name")
        segment = identifier(row["segment"], "SSID segment")
        if segment not in segments:
            raise ValueError(f"unknown segment {segment!r} on SSID {name!r}")
        if row["audience"] not in ("guest", "staff") or type(row["client_isolation"]) is not bool:
            raise ValueError(f"invalid audience or client isolation on {name}")
        unique(ssids, name, (row["audience"], segment, row["client_isolation"]), "SSID")
    if not any(audience == "guest" for audience, _, _ in ssids.values()):
        raise ValueError("at least one guest SSID is required")
    for row in rows(data["allowed_flows"], "allowed_flows"):
        unique(allowed, flow(row, segments), True, "allowed flow")
    return segments, ssids, allowed


def flow(row, segments):
    fields(row, "source destination service", "declared flow")
    source, destination, service = (identifier(row[key], key) for key in ("source", "destination", "service"))
    if source not in segments or destination not in segments:
        raise ValueError(f"unknown segment in {source!r} → {destination!r}")
    if service in {"*", "any", "all"} or "*" in service:
        raise ValueError("service must name one concrete service, not a wildcard")
    return source, destination, service


def report(data, approved):
    segments, ssids, allowed = design(data)
    fields(approved, "guest_service_flows", "policy")
    required = {}
    for row in rows(approved["guest_service_flows"], "guest_service_flows"):
        item = flow(row, segments)
        if segments[item[0]][2] != "guest" or segments[item[1]][2] != "guest-services":
            raise ValueError("policy may approve only guest-to-guest-services flows")
        unique(required, item, True, "guest service flow")
    issues = []

    def issue(code, detail):
        issues.append({"code": code, "detail": detail})

    guest_bound = set()
    for name, (audience, segment, client_isolation) in sorted(ssids.items()):
        if audience == "guest":
            guest_bound.add(segment)
            if segments[segment][2] != "guest":
                issue("guest-on-non-guest-segment", f"{name} → {segment}")
            if not client_isolation:
                issue("peer-isolation-off", name)
        elif segments[segment][2] != "trusted":
            issue("staff-on-non-trusted-segment", f"{name} → {segment}")

    names = sorted(segments)
    for index, left in enumerate(names):
        lv, ln, lz = segments[left]
        for right in names[index + 1:]:
            rv, rn, rz = segments[right]
            if "guest" not in {lz, rz} and not ({left, right} & guest_bound):
                continue
            if lv == rv:
                issue("guest-vlan-reused", f"{left} and {right} share VLAN {lv}")
            if ln.version == rn.version and ln.overlaps(rn):
                issue("guest-subnet-overlap", f"{left} ({ln}) and {right} ({rn})")

    for source, destination, service in sorted(allowed):
        sz, dz = segments[source][2], segments[destination][2]
        if "guest" not in {sz, dz} and not ({source, destination} & guest_bound):
            continue
        if (source, destination, service) not in required:
            issue("unapproved-guest-flow", f"{source} → {destination}: {service}")
    for source, destination, service in sorted(required.keys() - allowed.keys()):
        issue("missing-approved-guest-service", f"{source} → {destination}: {service}")
    return {
        "scope": "static declarations only",
        "guest_ssids": sum(audience == "guest" for audience, _, _ in ssids.values()),
        "approved_service_flows": len(required),
        "findings": issues,
    }


def read(path):
    return json.loads(Path(path).read_text(encoding="utf-8"), object_pairs_hook=unique_object)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("design")
    parser.add_argument("policy")
    parser.add_argument("--json", action="store_true", help="emit a machine-readable report")
    args = parser.parse_args()
    try:
        result = report(read(args.design), read(args.policy))
    except (ValueError, OSError) as error:
        print(f"invalid input: {error}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
    else:
        findings = result["findings"]
        print(f"Guest Wi-Fi design: {len(findings)} finding(s); static declarations only")
        for item in findings:
            print(f"[{item['code']}] {item['detail']}")
    return int(bool(result["findings"]))


if __name__ == "__main__":
    sys.exit(main())
