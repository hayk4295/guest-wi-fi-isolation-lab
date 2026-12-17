# Guest Wi-Fi Isolation Lab

Review a fictional office's network design before a guest Wi-Fi rollout. The
checker compares the declared SSID settings, VLANs, subnets and allowed service
flows against a separate guest-service policy.

Run with Python 3.10+ and no dependencies:

~~~bash
python audit.py site.example.json policy.example.json
python audit.py site.example.json policy.example.json --json
python -m unittest -v
~~~

The example has four findings: the guest SSID lacks peer isolation, the guest
and management segments reuse VLAN 30, guest-to-office printing is not approved,
and the approved portal flow is missing. The expected CLI exit code is **1**;
a design with no findings returns **0**, and invalid or incomplete input
returns **2** rather than a misleading pass.

## How the inputs work

- Each segment has a name, VLAN, one CIDR network and a zone: guest, trusted,
  guest-services or management. A guest segment must not share a VLAN or
  overlap a same-family subnet with another segment in this site.
- Each SSID identifies its audience and segment. The guest SSID must map to
  a guest segment and declare client isolation. Staff SSIDs map to trusted
  segments in this model.
- An allowed flow is an exact directional triple of source and destination
  segment names and a service label. These are declarations of new flow
  initiation, not stateful response rules. The separate policy permits only
  explicitly named flows from guest segments to dedicated guest-service
  segments. An empty list means no approved guest-service flows.

## Practice

Copy the site file to **site.practice.json**. Enable guest client isolation,
move **Admin** to unused VLAN 40, remove the guest-to-office printing entry,
and add the approved guest-to-portal flow exactly as shown in the policy.
Rerun the check. It should return **0**. Then temporarily put Admin on
**192.0.2.64/26** and confirm that distinct VLANs do not hide overlapping
address declarations.

This is an offline review of the inputs, not a test of a router or access
point. It does not send packets, detect live clients, read credentials,
change a configuration, verify default-deny behavior, or prove real-world
isolation. Use separate authorized operational validation before rollout.
