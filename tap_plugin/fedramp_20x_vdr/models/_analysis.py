"""What the two analysis record types share (`req-fedramp-20x-vdr-reachability`, `-exploitability`).

`network_reachability` and `likely_exploitability` are one analyzer's conclusion about one target, each with a required
boolean of its own. Their key, the other four fields and their edges are the same, so they are declared once here. Each
model still declares its own columns: Django columns cannot be shared without an abstract model, and the grid's model
registry is kept to concrete types.
"""

from __future__ import annotations

from typing import Any

#: Who wrote a conclusion and the analyzer's own identity for it (Q199a). Free text with no length bound: a bound needs
#: George's approval first (D9, no assumed lengths).
NATURAL_KEY: tuple[str, str] = ("analyzer", "analyzer_key")

#: The four target edges, most specific first (Q199b, Q201d): one per record.
ANALYZES_EXPOSURE = "ANALYZES_EXPOSURE__fedramp_20x_vdr"
ANALYZES_PROGRAM = "ANALYZES_PROGRAM__fedramp_20x_vdr"
ANALYZES_CONTAINER = "ANALYZES_CONTAINER__fedramp_20x_vdr"
ANALYZES_HOST = "ANALYZES_HOST__fedramp_20x_vdr"
TARGET_EDGES: tuple[str, ...] = (ANALYZES_EXPOSURE, ANALYZES_PROGRAM, ANALYZES_CONTAINER, ANALYZES_HOST)
#: The optional audit citation (Q201d). The resolution never reads it.
CITES_ANALYSIS_EVIDENCE = "CITES_ANALYSIS_EVIDENCE__fedramp_20x_vdr"


def field_schemas(flag: str) -> dict[str, Any]:
    """The CRUD schema of a record whose required boolean is ``flag``."""
    return {
        "analyzer": {"type": "string", "minLength": 1},
        "analyzer_key": {"type": "string", "minLength": 1},
        flag: {"type": "boolean"},
        # The analyzer's basis in its own shape, unbounded (Q199a). The resolution never reads it.
        "analysis": {"type": "object"},
        "analyzed_at": {"type": "string", "format": "date-time"},
    }


def validation_schemas(crud: dict[str, Any]) -> dict[str, Any]:
    return {name: {"validation": "jsonschema", "schema": schema} for name, schema in crud.items()}


def required(flag: str) -> list[str]:
    return ["analyzer", "analyzer_key", flag, "analysis", "analyzed_at"]
