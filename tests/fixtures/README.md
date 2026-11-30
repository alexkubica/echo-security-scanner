# Trivy fixture

`alpine-3.12.json` is a reduced real Trivy 0.76.2 report for `alpine:3.12`, scanned as `linux/amd64` on 2026-11-30. It retains the fields used by the parser and omits unrelated package inventories, references, and image build metadata.

It is a deterministic test input, not a promise about present-day scan counts. Alpine 3.12 is end-of-life; Trivy warned that vulnerability detection may be incomplete. Other edge cases are constructed explicitly in tests.
