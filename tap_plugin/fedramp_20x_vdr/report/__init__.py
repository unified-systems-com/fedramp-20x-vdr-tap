"""The pure core of the VDR report action (`req-fedramp-20x-vdr-report-action`).

Django-free: nothing here reads the grid, so the documents a run builds are a function of the records it hands in.
`schemas` validates against FedRAMP's vendored schemas, `screen` keeps exploit-enabling text out of every field, and
`records` turns one exposure's facts into its FedRAMP record and the three documents.
"""
