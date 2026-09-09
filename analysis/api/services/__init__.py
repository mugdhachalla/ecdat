"""
Application services: the only layer allowed to call into ECDAT intelligence
and persistence code. Routes call services; services call engines/pipelines/
persistence functions; nothing in this package performs risk, confidence,
PQC, or migration calculation of its own.
"""
