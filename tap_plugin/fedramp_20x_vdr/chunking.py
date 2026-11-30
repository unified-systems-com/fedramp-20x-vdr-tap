"""Write a run in bounded batches, one GRIFT document each (`req-fedramp-20x-vdr-chunked-write`).

Core takes an advisory lock for every natural key a batch writes and holds them all until the batch commits, in a table
of about ``max_locks_per_transaction x max_connections`` slots, so a run written as one batch fails once the grid is
big enough (the field report on stackarmor_vdr v0.7.0, which also met it on vdr_max). A run is therefore packed into
batches of at most `CHUNK_ROWS` rows (nodes, edges and edge deletions), in order, each in its own document: GRIFT
validates a whole document before it writes, so batches sharing one document would still be refused together.

A group is the rows that must land together: a node and the edges that name it by a batch-local ref. A group is never
split, so one bigger than the bound is a batch alone. Pure: no grid, no Django.

WORKAROUND(unified-systems-com/tap#1348): until core offers a chunked submit.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from typing import Any

#: The most rows one batch carries: about one lock a row. The bound George ruled for qualys's chunked write
#: (2026-11-23, qualys Q36b, `CHUNK_KEYS`) and for stackarmor_vdr's (Q161a, 2026-11-30). Read at call time.
CHUNK_ROWS = 2000

Row = dict[str, Any]
#: The nodes and edges that must land in one batch.
Group = tuple[list[Row], list[Row]]
#: Builds one batch (batch_entity, batch_node, nodes, edges) from its rows, its part number and the part count.
BatchOf = Callable[[list[Row], list[Row], int, int], Row]


def rows(group: Group) -> int:
    return len(group[0]) + len(group[1])


def pack(groups: Sequence[Group], max_rows: int | None = None) -> list[list[Group]]:
    """``groups`` packed in order into chunks of at most ``max_rows`` rows (`CHUNK_ROWS` when None); a group bigger
    than the bound is a chunk alone, and no group is ever split."""
    bound = CHUNK_ROWS if max_rows is None else max_rows
    chunks: list[list[Group]] = []
    size = 0
    for group in groups:
        n = rows(group)
        if chunks and size + n <= bound:
            chunks[-1].append(group)
            size += n
        else:
            chunks.append([group])
            size = n
    return chunks


def documents(sections: Sequence[Sequence[Group]], batch_of: BatchOf) -> list[Row]:
    """One GRIFT document per chunk, in order, each with core's format header.

    ``sections`` are packed one after another and never share a chunk, so every row of an earlier section is written
    before any row of a later one: a later section's first batch is sent only once every earlier batch has committed.
    """
    from tap_grid.grift.upgrade import build_header

    chunks = [chunk for section in sections for chunk in pack(section)]
    out: list[Row] = []
    for part, chunk in enumerate(chunks, start=1):
        nodes = [node for group in chunk for node in group[0]]
        edges = [edge for group in chunk for edge in group[1]]
        document: Row = {"_reserved": {}, "batches": [batch_of(nodes, edges, part, len(chunks))]}
        document["metadata"] = build_header(document)
        out.append(document)
    return out
