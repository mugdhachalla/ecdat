"""Pydantic request/response schemas for the ECDAT API layer.

Every response schema in this package is a field-for-field serialization
mirror of an existing, frozen ECDAT contract object's to_dict() output (see
each module's docstring for its authoritative source). None of them
introduce a new field, enum value, or computed value -- they exist only so
FastAPI can generate accurate OpenAPI documentation and validate outgoing
shapes.
"""
