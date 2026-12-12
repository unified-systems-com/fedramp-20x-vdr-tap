"""Validate a stored `UUIDField` value as the text its payload schema describes.

WORKAROUND(unified-systems-com/tap#1889): core's `full_validate` re-validates a loaded row's fields against their
schemas and turns dates into text first, but not a `uuid.UUID`. So a `UUIDField` with the payload schema
`{"type": ["string", ...], "format": "uuid"}` passes on create and then fails every later service write of the row
("UUID('…') is not of type 'string'"). These fields use a `function` validation that checks `str(value)` instead.
Drop this module, and the `validate_<field>` methods that call it, once core does the same.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterable, Mapping
from typing import Any

import jsonschema
from django.core.exceptions import ValidationError

from tap.jsonfiles import jsonschema_validate


def validations(schemas: Mapping[str, Any], uuid_fields: Iterable[str]) -> dict[str, dict[str, Any]]:
    """A model's `FIELD_VALIDATION_SCHEMA`: `jsonschema` for each field, `function` for each of `uuid_fields`."""
    wanted = set(uuid_fields)
    missing = wanted - set(schemas)
    if missing:
        raise ValueError(f"no schema for UUID field(s): {', '.join(sorted(missing))}")
    return {
        name: {"validation": "function"} if name in wanted else {"validation": "jsonschema", "schema": schema}
        for name, schema in schemas.items()
    }


def check(value: Any, schema: Mapping[str, Any], field: str) -> None:
    """Validate `value` against `schema`, a `uuid.UUID` as its text; raise `ValidationError` naming `field`."""
    try:
        jsonschema_validate(str(value) if isinstance(value, uuid.UUID) else value, dict(schema))
    except jsonschema.ValidationError as exc:
        raise ValidationError({field: [exc.message]}) from exc
