# IOS Config Standardizer

Rename the objects in a Cisco IOS configuration — prefix-lists, route-maps, ACLs,
NAT pools and the IPSec/IKEv2 chain — to a consistent convention, across every
VRF on the router, in one pass.

The point of difference is that names are chosen from what an object **does**,
not from what it is currently called. A prefix-list applied inbound from an
external BGP peer describes routes arriving from that partner, so it is named
that way regardless of whether someone called it `nw-in-filter`, `CONT_IMPORT`
or `pl-temp-2`.

```
fabrikam-remote          ->  PL-FABRIKAM-TO-ACME      filters routes arriving from the partner
fab-out                  ->  RM-ACME-TO-FABRIKAM-OUT  applied outbound on external peer 10.201.0.2
lsw-fab-in               ->  RM-ACME-TO-FABRIKAM-INT-IN  applied inbound on internal peer 172.16.201.2
fabrikam-translated      ->  PL-NAT-ACME-TO-FABRIKAM  translated addresses: internal-in and external-out sets differ
```

Every rename carries the reason it was chosen, so the output is reviewable
rather than something you have to take on trust.

## What it does

- **Whole-config input.** Hand it a full router configuration. It discovers
  every VRF and cuts the config into per-VRF slices by walking references
  outwards — VRF definition, interfaces, BGP address-family, static routes and
  NAT, then the route-maps, prefix-lists, ACLs (extended and standard), NAT
  pools, tracks and IP SLA operations, and the whole crypto chain those
  reach. IKEv2 policies (and their proposals) go to every VRF whose tunnels
  IOS would use them for, matched by front-door VRF and local address, as
  IOS does; an IKEv2 profile no tunnel reaches goes to the VRF its
  `match fvrf` names.
- **Shared-object safety.** Objects reachable from more than one VRF are
  reported and left alone. Renaming a prefix-list to suit one partner silently
  changes the other VRFs that use it; the tool refuses by default and tells you
  what it skipped.
- **Semantic direction.** BGP neighbours are classified as internal or external
  from their descriptions and applied route-maps, which is what lets the tool
  name objects by direction and peer type.
- **NAT inference.** When the prefixes received from a partner differ from the
  prefixes advertised internally, addresses are being translated somewhere. The
  affected lists get a NAT component in their name.
- **A change script to apply it.** IOS cannot rename an object, so for each
  VRF the tool also writes the commands that do it on a live router: copy
  each object under its new name, point everything at the copy, then remove
  the old one. Routing policy is the same at every step. The steps that do
  drop traffic (re-applying `tunnel protection`, replacing a NAT rule) are
  marked `DISRUPTIVE` in the script.
- **Secrets stay out of the output.** With `--redact`, and always in the web
  app, pre-shared keys, passwords, SNMP communities and server keys are
  removed before anything is processed, so no config, diff, script or report
  contains them.
- **Configurable everything.** No organisation name, site code or internal
  terminology is hardcoded. Set `org` and the prefixes; the scheme follows.

## Install

```bash
git clone https://github.com/bobbyhathi/ios-config-standardizer.git
cd ios-config-standardizer
python -m venv .venv && source .venv/bin/activate
pip install -e ".[ui,dev]"
```

## Use

Inspect what is in a config before changing anything:

```bash
iosstd inspect examples/multi_vrf_router.cfg
```

Preview renames without writing:

```bash
iosstd standardise router.cfg --org ACME --dry-run --verbose
```

Write out one standardised config and one change script per VRF, plus a CSV
and JSON report, with secrets removed:

```bash
iosstd standardise router.cfg --org ACME --out ./standardised --diff --zip --redact
```

`<VRF>.cfg` is the VRF's configuration with the new names, for review.
`<VRF>-change.txt` is what you paste onto the router, after reading it. When
`--rename-shared` is on, run the scripts in VRF order: an object shared
between VRFs is created by the first script and removed by the last.

Or use the UI:

```bash
streamlit run app/streamlit_app.py
```

As a library:

```python
from iosstd import standardize_whole_config, NamingConventions

whole = standardize_whole_config(open("router.cfg").read(),
                                 NamingConventions(org="ACME"))
for vrf, result in whole.results.items():
    print(vrf, len(result.replacements), "renames")
```

## Naming scheme

Names are assembled from a prefix, the organisation code, the partner name and
a direction:

| Object | Pattern | Example |
|---|---|---|
| Prefix-list, inbound | `PL-<PARTNER>-TO-<ORG>` | `PL-FABRIKAM-TO-ACME` |
| Prefix-list, outbound | `PL-<ORG>-TO-<PARTNER>` | `PL-ACME-TO-FABRIKAM` |
| Prefix-list, translated | `PL-NAT-…` | `PL-NAT-ACME-TO-FABRIKAM` |
| Prefix-list, default route | `PL-<PARTNER>-DEFAULT-ROUTE` | `PL-FABRIKAM-DEFAULT-ROUTE` |
| Route-map, external in | `RM-<PARTNER>-TO-<ORG>-IN` | `RM-FABRIKAM-TO-ACME-IN` |
| Route-map, internal in | `RM-<ORG>-TO-<PARTNER>-INT-IN` | `RM-ACME-TO-FABRIKAM-INT-IN` |
| IKEv2 keyring | `IKE2-KEY-<PARTNER>` | `IKE2-KEY-FABRIKAM` |
| IPSec profile | `IPSEC-PROF-<PARTNER>` | `IPSEC-PROF-FABRIKAM` |

Every component is a field on `NamingConventions`, settable in the UI, on the
CLI with `--conventions conventions.json`, or in code.

## Architecture

```
src/iosstd/
  blocks.py        indentation-aware IOS block parser
  discovery.py     read-only analysis: VRFs, BGP peers, prefix-list usage
  slicing.py       whole config -> per-VRF slices + shared-object detection
  standardize.py   the naming engine (pure functions, no UI dependency)
  renaming.py      boundary-safe rename application
  conventions.py   all configurable naming, in one place
  exporters.py     CSV / JSON / YAML / diff / zip
  changes.py       renames -> ordered IOS change script
  redact.py        removes secrets before processing
  cli.py           command-line entry point
app/streamlit_app.py
```

The engine has no Streamlit or file-IO dependency, which is what makes it
testable and lets the same code back both the UI and the CLI.

## Tests

```bash
pytest
```

Fixtures are entirely synthetic — fictional partners (Northwind, Contoso,
Fabrikam) and documentation-range addressing from RFC 5737 and RFC 1918. No
real configuration is included, and `.gitignore` refuses `*.cfg` outside
`examples/`.

## Limitations

- IOS and IOS-XE syntax. IOS-XR and NX-OS are not parsed.
- VRF names themselves are only case-normalised, not restructured.
- The crypto chain is followed through `tunnel protection` → IPSec profile →
  transform-set / IKEv2 profile → keyring, plus the IKEv2 policies and
  proposals that serve each tunnel. Crypto maps (the older, non-VTI style)
  are not yet traced.
- Tracks, IP SLAs, standard ACLs and IKEv2 policies and proposals are
  carried in the slices so each VRF's config is complete, but are not
  renamed: the naming scheme covers route-maps, prefix-lists, extended ACLs,
  NAT pools and the IPsec/IKEv2 profiles, transform-sets and keyrings.
- NAT inference is a heuristic based on differing prefix sets. Review the diff.
- The per-VRF `.cfg` files are for review, not for loading onto a router: use
  the change script for that.
- VRF renames (case only) are not in the change script. Renaming a VRF
  removes it from its interfaces, which deletes their IP addresses.
- Redaction covers a list of known commands. A secret in a command not on
  the list passes through, so check before sharing output.

## Licence

MIT.
