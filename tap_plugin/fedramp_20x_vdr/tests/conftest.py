"""Shared test scaffolding for the fedramp_20x_vdr plugin's suite."""


def dimension_view(entity) -> dict:
    """An entity's dimensions as ``{name: value}``, whichever way the grid under test stores them.

    A grid from tap 0.3.4 or earlier stores that map directly. A later one keys it by Dimension
    node and wraps each value; its own ``view`` turns that back into names and values.
    """
    try:
        from tap_grid.dimension_names import view
    except ImportError:
        return dict(entity.dimensions or {})
    return view(entity.dimensions)


import pytest  # noqa: E402


@pytest.fixture
def method_registry():
    """The method registry, emptied of nothing and restored after the test, so a test may register a scheme."""
    from tap_plugin.fedramp_20x_vdr import methods

    saved = dict(methods._REGISTRY)
    try:
        yield methods
    finally:
        methods._REGISTRY.clear()
        methods._REGISTRY.update(saved)
