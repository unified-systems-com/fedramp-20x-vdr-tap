"""The method registry: which method writes which scheme (`req-fedramp-20x-vdr-method`, `-method-7`).

A method plugin registers its scheme once, at ``ready()``::

    from tap_plugin.fedramp_20x_vdr.methods import register_method

    register_method(
        scheme="stackarmor",
        evaluator="stackarmor_vdr",
        collector=("stackarmor_vdr", "stackarmor"),
        accepts_evidence=False,
        documented_defaults=("unclassified_is_high", ...),
    )

The registry is what binds a scheme to the one method that writes it. A method-set factor counts (``backed_factors``)
only when the evaluation's ``scheme`` is registered, its ``evaluator`` equals the registration's ``evaluator``, its
``evaluated_at`` is set, and either a ``CITES_INPUT`` edge lists that factor in ``factors`` or the evaluation's
``method_defaults`` column names, for that factor, only defaults the method declared here (``documented_defaults``,
required: ``()`` for a method that has none). ``accepts_evidence`` is required, never
defaulted: whether a person's ``CITES_FACTOR_EVIDENCE`` may back a factor on that scheme's evaluations (an unregistered
scheme accepts it; a scheme registered with ``False`` ignores it). A second registration of one scheme is
refused with ``MethodRegistrationError``, raised from the second plugin's ``ready()``, so the instance fails at startup;
the identical registration repeated (an app registry populated twice in one process) is the same method and is accepted.

`method_input_problems` is the shipped check: every evaluation carrying a ``CITES_INPUT`` edge or naming a default whose
scheme is unregistered or whose ``evaluator`` differs from the registration, every evaluation naming a default its
method did not declare, every ``CITES_FACTOR_EVIDENCE`` edge on a scheme registered with ``accepts_evidence=False``,
and every edge of the retired ``CITES_METHOD_INPUT`` type. Each of those backs nothing.

The registry is process memory, filled by ``ready()``, and holds no node.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

#: The edge a method backs factors with: one edge per (evaluation, input), the factors it backs listed in `factors`
#: (`req-fedramp-20x-vdr-method-2`, v0.4.0, George Q162c).
METHOD_INPUT_EDGE = "CITES_INPUT__fedramp_20x_vdr"
#: The v0.3 edge, one per (evaluation, input, factor). Retired in v0.4.0: nothing writes it, it backs nothing, and a
#: method deletes its own (`req-fedramp-20x-vdr-method-9`). Its type stays declared so old rows can be read and deleted.
RETIRED_METHOD_INPUT_EDGE = "CITES_METHOD_INPUT__fedramp_20x_vdr"
#: A person's evidence for a factor (`req-fedramp-20x-vdr-evidence`).
FACTOR_EVIDENCE_EDGE = "CITES_FACTOR_EVIDENCE__fedramp_20x_vdr"


class MethodRegistrationError(ValueError):
    """A registration that would bind one scheme to two methods, or that is malformed."""


@dataclass(frozen=True)
class Method:
    """One registered method: its scheme, the evaluator it writes, its collector as ``(scope, key)``, whether a
    person's evidence may back a factor on its evaluations, and the names of its documented defaults (sorted)."""

    scheme: str
    evaluator: str
    collector: tuple[str, str]
    accepts_evidence: bool
    documented_defaults: tuple[str, ...]


_REGISTRY: dict[str, Method] = {}
#: The longest default name the `method_defaults` column schema accepts.
MAX_DEFAULT_NAME = 128


def register_method(
    *,
    scheme: str,
    evaluator: str,
    collector: tuple[str, str],
    accepts_evidence: bool,
    documented_defaults: tuple[str, ...] | list[str],
) -> Method:
    """Bind ``scheme`` to the method that writes it; refuse a scheme that is already registered.

    ``collector`` is the method collector's ``(scope, key)`` as passed to ``tap_cares.registry.register_collector``.
    ``documented_defaults`` names every default the method documents (its policy or calibration records' names), the
    names its evaluations may put in ``method_defaults``; required, ``()`` for a method with none.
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
    if not isinstance(accepts_evidence, bool):
        raise MethodRegistrationError("accepts_evidence must be True or False; it is never defaulted")
    if not isinstance(documented_defaults, (tuple, list)) or not all(
        isinstance(name, str) and 1 <= len(name) <= MAX_DEFAULT_NAME for name in documented_defaults
    ):
        raise MethodRegistrationError(
            f"documented_defaults must be a tuple of names of 1 to {MAX_DEFAULT_NAME} characters; () for none"
        )
    if len(set(documented_defaults)) != len(documented_defaults):
        raise MethodRegistrationError("documented_defaults names a default twice")
    method = Method(
        scheme=scheme,
        evaluator=evaluator,
        collector=collector,
        accepts_evidence=accepts_evidence,
        documented_defaults=tuple(sorted(documented_defaults)),
    )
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


def declared_defaults_back(scheme: str, names: object) -> bool:
    """True when ``names`` is a non-empty list of defaults all declared by ``scheme``'s registered method (fail closed)."""
    method = _REGISTRY.get(scheme)
    if method is None or not isinstance(names, list) or not names:
        return False
    return all(isinstance(name, str) and name in method.documented_defaults for name in names)


def evidence_accepted(scheme: str) -> bool:
    """True when a person's evidence may back a factor on ``scheme``: unregistered, or registered with ``accepts_evidence``."""
    method = _REGISTRY.get(scheme)
    return method is None or method.accepts_evidence


def method_input_problems(*, db_alias: str = "default") -> list[dict[str, Any]]:
    """Every evaluation with backing that backs nothing (`req-fedramp-20x-vdr-method-7`, `-9`).

    One row per evaluation and problem: ``evaluation_id``, ``scheme``, ``evaluator``, ``registered_evaluator`` (``None``
    when the scheme is unregistered) and ``problem``: ``unregistered_scheme`` or ``evaluator_mismatch`` for a
    ``CITES_INPUT`` edge or a named default, ``undeclared_default`` for a ``method_defaults`` name the method did not
    declare, ``evidence_not_accepted`` for a ``CITES_FACTOR_EVIDENCE`` edge on a scheme registered with
    ``accepts_evidence=False``, and ``retired_input_edge`` for an edge of the retired ``CITES_METHOD_INPUT`` type. Reads
    through ``tap_grid.gryphon.read_scope`` with the caller's ``db_alias``; writes nothing.
    """
    from tap_grid.gryphon import read_scope

    from .models.vdr_evaluation import VdrEvaluation

    scope = read_scope.DEFAULT_SCOPE
    cited: dict[str, set[str]] = {}  # evaluation id -> the backing edge types it carries
    for evaluation, edge_type in (
        read_scope.edge_relation(scope, db_alias=db_alias)
        .filter(edge_type__in=[METHOD_INPUT_EDGE, FACTOR_EVIDENCE_EDGE, RETIRED_METHOD_INPUT_EDGE])
        .values_list("from_entity_id", "edge_type")
    ):
        cited.setdefault(str(evaluation), set()).add(edge_type)
    rows = read_scope.node_relation(scope, VdrEvaluation, db_alias=db_alias)
    named = {str(pk) for pk in rows.filter(method_defaults__isnull=False).values_list("entity_id", flat=True)}
    wanted = sorted(set(cited) | named)
    if not wanted:
        return []
    out: list[dict[str, Any]] = []
    for row in rows.filter(entity_id__in=wanted):
        method = _REGISTRY.get(row.scheme)
        edges = cited.get(str(row.entity_id), set())
        defaults = row.method_defaults if isinstance(row.method_defaults, dict) else {}
        problems: list[str] = []
        if METHOD_INPUT_EDGE in edges or defaults:
            if method is None:
                problems.append("unregistered_scheme")
            elif row.evaluator != method.evaluator:
                problems.append("evaluator_mismatch")
        if method is not None and any(
            not isinstance(names, list) or any(name not in method.documented_defaults for name in names)
            for names in defaults.values()
        ):
            problems.append("undeclared_default")
        if FACTOR_EVIDENCE_EDGE in edges and method is not None and not method.accepts_evidence:
            problems.append("evidence_not_accepted")
        if RETIRED_METHOD_INPUT_EDGE in edges:
            problems.append("retired_input_edge")
        out.extend(
            {
                "evaluation_id": str(row.entity_id),
                "scheme": row.scheme,
                "evaluator": row.evaluator,
                "registered_evaluator": method.evaluator if method else None,
                "problem": problem,
            }
            for problem in problems
        )
    return sorted(out, key=lambda r: (r["scheme"], r["evaluation_id"], r["problem"]))


def vdr_method_inputs_check(search: Any, inputs: dict[str, Any], *, db_alias: str, layer: str = "full") -> dict[str, Any]:
    """The `module` Search runner over `method_input_problems`: the method-input edges that back nothing.

    req-fedramp-20x-vdr-method-7
    """
    unknown = sorted(set(inputs or {}))
    if unknown:
        raise ValueError(f"unknown input {', '.join(unknown)}")
    rows = method_input_problems(db_alias=db_alias)
    return {"nodes": [], "edges": [], "rows": rows, "info": {"row_count": len(rows)}, "warnings": {}}
