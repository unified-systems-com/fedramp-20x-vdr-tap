"""The method registry: which method writes which scheme (`req-fedramp-20x-vdr-method`, `-method-7`).

A method plugin registers its scheme once, at ``ready()``::

    from tap_plugin.fedramp_20x_vdr.methods import register_method

    register_method(scheme="stackarmor", evaluator="stackarmor_vdr", collector=("stackarmor_vdr", "stackarmor"))

The registry is what binds a scheme to the one method that writes it. A method-set factor counts (``backed_factors``)
only when the evaluation's ``scheme`` is registered, its ``evaluator`` equals the registration's ``evaluator``, its
``evaluated_at`` is set and a ``CITES_METHOD_INPUT`` edge for that factor exists. A second registration of one scheme is
refused with ``MethodRegistrationError``, raised from the second plugin's ``ready()``, so the instance fails at startup;
the identical registration repeated (an app registry populated twice in one process) is the same method and is accepted.

`method_input_problems` is the shipped check: every evaluation carrying a ``CITES_METHOD_INPUT`` edge whose scheme is
unregistered or whose ``evaluator`` differs from the registration. Such an edge backs nothing.

The registry is process memory, filled by ``ready()``, and holds no node.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

#: The edge a method backs a factor with (`req-fedramp-20x-vdr-method-2`).
METHOD_INPUT_EDGE = "CITES_METHOD_INPUT__fedramp_20x_vdr"


class MethodRegistrationError(ValueError):
    """A registration that would bind one scheme to two methods, or that is malformed."""


@dataclass(frozen=True)
class Method:
    """One registered method: its scheme, the evaluator it writes, and its collector as ``(scope, key)``."""

    scheme: str
    evaluator: str
    collector: tuple[str, str]


_REGISTRY: dict[str, Method] = {}


def register_method(*, scheme: str, evaluator: str, collector: tuple[str, str]) -> Method:
    """Bind ``scheme`` to the method that writes it; refuse a scheme that is already registered.

    ``collector`` is the method collector's ``(scope, key)`` as passed to ``tap_cares.registry.register_collector``.
    """
    if not isinstance(scheme, str) or not 1 <= len(scheme) <= 64:
        raise MethodRegistrationError("scheme must be a string of 1 to 64 characters")
    if not isinstance(evaluator, str) or not evaluator:
        raise MethodRegistrationError("evaluator must be a non-empty string")
    if (
        not isinstance(collector, tuple)
        or len(collector) != 2
        or not all(isinstance(part, str) and part for part in collector)
    ):
        raise MethodRegistrationError("collector must be a (scope, key) pair of non-empty strings")
    method = Method(scheme=scheme, evaluator=evaluator, collector=collector)
    existing = _REGISTRY.get(scheme)
    if existing == method:
        # The same registration again (an app registry populated twice in one process) is not a second method.
        return existing
    if existing is not None:
        raise MethodRegistrationError(
            f"scheme {scheme!r} is already registered to evaluator {existing.evaluator!r} "
            f"(collector {existing.collector[0]}:{existing.collector[1]}); one method writes one scheme "
            "(req-fedramp-20x-vdr-method-7)"
        )
    _REGISTRY[scheme] = method
    return method


def registered_method(scheme: str) -> Method | None:
    """The registration of ``scheme``, or ``None`` when no method registered it."""
    return _REGISTRY.get(scheme)


def registered_methods() -> dict[str, Method]:
    """Every registration, by scheme (a copy)."""
    return dict(_REGISTRY)


def method_backs(scheme: str, evaluator: str | None) -> bool:
    """True when ``scheme`` is registered and ``evaluator`` is its registered evaluator."""
    method = _REGISTRY.get(scheme)
    return method is not None and evaluator == method.evaluator


def method_input_problems(*, db_alias: str = "default") -> list[dict[str, Any]]:
    """Every evaluation with a ``CITES_METHOD_INPUT`` edge that backs nothing (`req-fedramp-20x-vdr-method-7`).

    One row per such evaluation: ``evaluation_id``, ``scheme``, ``evaluator``, ``registered_evaluator`` (``None`` when
    the scheme is unregistered) and ``problem`` (``unregistered_scheme`` or ``evaluator_mismatch``). Reads through
    ``tap_grid.gryphon.read_scope`` with the caller's ``db_alias``; writes nothing.
    """
    from tap_grid.gryphon import read_scope

    from .models.vdr_evaluation import VdrEvaluation

    scope = read_scope.DEFAULT_SCOPE
    cited = {
        str(e)
        for e in read_scope.edge_relation(scope, db_alias=db_alias)
        .filter(edge_type=METHOD_INPUT_EDGE)
        .values_list("from_entity_id", flat=True)
    }
    if not cited:
        return []
    out: list[dict[str, Any]] = []
    for row in read_scope.node_relation(scope, VdrEvaluation, db_alias=db_alias).filter(entity_id__in=sorted(cited)):
        method = _REGISTRY.get(row.scheme)
        if method is None:
            problem = "unregistered_scheme"
        elif row.evaluator != method.evaluator:
            problem = "evaluator_mismatch"
        else:
            continue
        out.append(
            {
                "evaluation_id": str(row.entity_id),
                "scheme": row.scheme,
                "evaluator": row.evaluator,
                "registered_evaluator": method.evaluator if method else None,
                "problem": problem,
            }
        )
    return sorted(out, key=lambda r: (r["scheme"], r["evaluation_id"]))


def vdr_method_inputs_check(search: Any, inputs: dict[str, Any], *, db_alias: str, layer: str = "full") -> dict[str, Any]:
    """The `module` Search runner over `method_input_problems`: the method-input edges that back nothing.

    req-fedramp-20x-vdr-method-7
    """
    unknown = sorted(set(inputs or {}))
    if unknown:
        raise ValueError(f"unknown input {', '.join(unknown)}")
    rows = method_input_problems(db_alias=db_alias)
    return {"nodes": [], "edges": [], "rows": rows, "info": {"row_count": len(rows)}, "warnings": {}}
