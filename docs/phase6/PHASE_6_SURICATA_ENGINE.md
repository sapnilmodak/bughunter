# Suricata engine (Suricata 7.0.10)

**Static checks:** rule header and options parse, numeric unique `sid`, flowbit dependencies satisfied within the entry, at most 200 rules. `lua`, `luajit`, `filestore`, `dataset`, `datarep`, `filemd5`, `filesha1`, `filesha256` are refused because they read or run files.

**Validation:** `suricata -T` on the submitted rules; any error line rejects them.

**Offline test:** `suricata -r <pcap>` in a temporary directory with only the submitted rules; alerts are read from `eve.json`. Captures up to 5 MB. No traffic is ever injected into a network. Test captures are synthetic one-packet files.

Runs as the API user with CPU limits and a timeout (no container isolation). Tested as root and as uid 10001. The main `Dockerfile` installs Suricata best-effort; that full image was not rebuilt in this work (a derived image with the same packages was).

Duplicate `sid` detection is per rule entry, not across the registry. Alert correlation with validations uses the `sid` as `rule_ref`.
