"""Cyber Threat Intelligence Data Platform.

A small, readable medallion pipeline:

    ingest   -> bronze (raw payloads, one row per pull)
    transform-> silver (typed entities)
    model    -> gold   (galaxy schema + risk scores)
    alert    -> Telegram / email for anything at or above the threshold
"""

__version__ = "1.0.0"
