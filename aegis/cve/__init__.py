"""CVE intelligence: component detection + known-CVE matching via OSV.dev and NVD.

This finds KNOWN vulnerabilities by detecting a target's components/versions and
matching them against the authoritative advisory databases — it does not scan an
arbitrary target against every signature. Firmware version-string matches are
candidates to verify, never confirmed hits.
"""
