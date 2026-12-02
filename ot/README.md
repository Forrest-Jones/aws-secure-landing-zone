# Applying this pattern to energy / OT segmentation (IEC 62443 zones and conduits)

This is a **conceptual note**, not a certified or tested OT design. The Terraform in this repo is a cloud workload baseline. It does not model PLCs, RTUs, SCADA protocols or safety systems. What does transfer is the *thinking*: define zones, control every conduit, deny by default, log everything, and make remote access explicit.

## Vocabulary

- **Zone** (IEC 62443-3-2): a group of assets with the same security requirements, for example "control network for compressor station A".
- **Conduit**: the controlled communication path between zones. Every flow between zones should go through a conduit that is documented, restricted, and monitored.
- **Security Level target (SL-T)**: how strong the protection of a zone or conduit needs to be, set by risk assessment. This repo does not assign any.

## How the pieces map

| This repo | IEC 62443 / OT idea | Notes |
| --- | --- | --- |
| Private subnets, no inbound rules | A protected zone with no unsolicited inbound conduit | Same principle as "nothing initiates into the control zone" |
| Public subnet holding only the NAT gateway | A thin boundary or DMZ, with nothing else in it | In OT this is the Purdue level 3.5 industrial DMZ (IDMZ). It would hold jump hosts, historians-replicas and patch relays, not just a NAT |
| Security groups + NACLs | Conduit filtering at two layers (stateful and stateless) | Firewalls and layer-3 switch ACLs on a plant network. IEC 62443-3-3 SR 5.2 (zone boundary protection) is the closest requirement |
| Separate subnets / tiers | Network segmentation (SR 5.1) | Zones would be separate VLANs or firewalled segments, not just subnets |
| Session Manager (outbound-only, IAM, MFA-gated, session recording) | **Secure remote access conduit** | OT remote access should be brokered, authenticated with MFA, time-limited, logged, and terminated in the IDMZ, never directly into level 2 or lower. Relevant to SR 1.13 (access via untrusted networks) and SR 2.8 (auditable events) |
| CloudTrail, flow logs, Session Manager logs | Audit and monitoring (SR 2.8, SR 6.1, SR 6.2) | OT also needs passive protocol-aware monitoring (Dragos, Claroty, Nozomi or similar), which GuardDuty does not replace |
| AWS Config rules + Terraform | Configuration baseline and asset inventory | Config drift detection is the cloud version of a baseline and change-detection program for OT assets |
| Least-privilege roles, no static keys | Account management and authenticator handling (SR 1.x, SR 2.1) | In OT, shared local accounts and vendor-default passwords are the usual problem |
| KMS + TLS-only | Data confidentiality and integrity in transit and at rest (SR 3.1, SR 4.1, SR 4.3) | Many legacy industrial protocols (Modbus, DNP3 without Secure Authentication) are not encrypted at all. Conduits must compensate |

## A simple zone and conduit sketch

```mermaid
flowchart LR
    subgraph ent["Enterprise zone (Purdue 4-5)"]
        corp["Corporate IT / cloud"]
    end
    subgraph dmz["Industrial DMZ (3.5)"]
        jump["MFA jump host<br/>+ session recording"]
        hist["Historian replica"]
    end
    subgraph ops["Operations zone (3)"]
        scada["SCADA servers"]
    end
    subgraph ctl["Control zone (2 / 1)"]
        plc["PLCs / RTUs"]
    end

    corp -- "C1: brokered remote access<br/>MFA, logged" --> jump
    hist -- "C2: data out only" --> corp
    jump -- "C3: allow-listed protocols" --> scada
    scada -- "C4: allow-listed ICS protocol" --> plc
```

Each arrow is a conduit with a written rule: source, destination, protocol, direction, owner, and who is told when it changes. The repo's habit of keeping rules in code with scans on every change is the part worth copying: a reviewable, diffable record of what is allowed to talk to what.

## What does not transfer

- **Availability and safety come first in OT.** A rule that is fine for a web server (reboot, patch, auto-remediate) can be dangerous in a process environment. Detect-and-alert is the default, not auto-remediation.
- **Protocols and timing.** Deterministic, low-latency, often unauthenticated protocols do not behave like HTTPS.
- **Patching.** OT assets can be unpatchable for years, so segmentation and monitoring carry more weight.
- **Data diodes and one-way flows** are hardware or strictly engineered controls. A security group is not a data diode.
- **Physical and safety systems** (SIS) are separate zones with their own rules and are outside this repo.
- **Not a compliance claim.** Nothing here makes a facility compliant with IEC 62443, NERC CIP, or TSA pipeline directives.

## Ideas to extend this into an OT-flavoured lab

1. Model the Purdue levels as separate VPCs (or subnets) with explicit transit rules, and express each conduit as a Terraform module with a required `purpose` and `owner` tag.
2. Add a "historian replica" that receives data from a simulated OT subnet via a one-way-in rule and has no path back.
3. Add VPC Traffic Mirroring or a flow-log analysis job to flag any flow that is not in the conduit allow-list.
4. Write the zone and conduit table as data (YAML) and generate the security groups and NACLs from it, with a test that fails if a rule exists that is not in the table.
