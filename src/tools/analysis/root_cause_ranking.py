# Copyright OpenSearch Contributors
# SPDX-License-Identifier: Apache-2.0

"""Root-cause component ranking via multi-dimension joint anomaly scoring.

Single-metric change ranking (MetricChangeAnalysisTool) localises the *loudest*
metric, which in distributed RCA is frequently a downstream victim, not the
origin. This tool instead scores each ENTITY by how many of its metrics deviate
from baseline *together* — a real root cause makes a coherent family of its own
metrics move, whereas a victim shows one inflated symptom and a noise source
shows a single isolated artifact. (This is the same robust baseline-normalised
deviation idea as SOTA metric RCA such as BARO; the addition is the per-entity
co-deviation count, which suppresses single-metric victims.)

GENERALISED FOR ARBITRARY OBSERVABILITY SCHEMAS. The caller names the entity
dimension(s) to rank on via ``group_fields`` — one board per dimension — so the
same tool works across telemetry conventions:

  * OpenSearch/OpenRCA long format : group_fields=['cmdb_id']
  * OpenTelemetry resource attrs   : group_fields=['k8s.node.name',
                                      'k8s.pod.name','service.name']
  * Prometheus-style wide format   : group_fields=['instance'] (or parsed
                                      from column-name prefixes)

Each dimension is an independent hypothesis about *what level the fault lives
at* (host vs pod vs service vs AZ ...). The tool does not pick the level for you
— it returns every requested board plus a ``separation`` score per board (how
decisively the #1 entity beats #2, i.e. (s1-s2)/s1), so the caller can see at
which level one entity stands out most clearly, which is the level the fault
most likely originates at. A higher-separation board is a stronger
localisation.

``entity_split`` is an optional adapter for indices that pack a hierarchy into
ONE composite id (e.g. OpenRCA Market ``node-6.adservice-0``): it derives both a
node-level and a leaf-level board from the single id. Prefer real per-dimension
``group_fields`` when the schema exposes them as separate attributes.
"""

import logging
from collections import Counter
from .data_fetching_helper import (
    AnalysisParameters,
    format_time_string,
    get_field_types,
    get_number_fields,
)
from opensearchpy.exceptions import RequestError
from typing import Dict, List, Optional, Sequence, Tuple

logger = logging.getLogger(__name__)

# Cap on entity buckets pulled from the terms agg.
ENTITY_TERMS_SIZE = 1000
# A metric counts as anomalous only if its robust z-score clears this AND the
# move is materially large (guards against statistically-significant trivia).
Z_THRESHOLD = 3.0
REL_THRESHOLD = 0.15
ABS_THRESHOLD = 1.0
# Floor the baseline std at this fraction of |mean| so a near-flat baseline does
# not produce an infinite z on a microscopic move.
STD_FLOOR_FRAC = 0.05
# Per-request leaf-agg batch for the wide path (cols * 2 windows stays well
# under search.max_buckets).
WIDE_BATCH = 150


# ----------------------------------------------------------------------------
# Scoring primitives (validated; shared by every path)
# ----------------------------------------------------------------------------

def _robust_z(base_mean, base_std, win_mean):
    denom = max(base_std or 0.0, abs(base_mean) * STD_FLOOR_FRAC, 1e-9)
    return abs(win_mean - base_mean) / denom


def _is_artifact(base_mean, win_mean):
    # baseline ~0 AND window ~0: a 0 -> tiny move whose z is astronomical but
    # carries no real signal.
    return abs(base_mean) < 1e-6 and abs(win_mean) < 0.5


def _anomaly_z(stats_base: dict, stats_win: dict):
    """Return the robust z-score when the KPI is anomalous (z >= threshold AND a
    materially large move, 0->tiny artifacts filtered), else None. The z is
    reused for strength-weighting in the board score so a single huge deviation
    can outweigh several marginal ones."""
    if not stats_base.get('count') or not stats_win.get('count'):
        return None
    bmean, bstd, wmean = stats_base.get('avg'), stats_base.get('std_deviation'), stats_win.get('avg')
    if bmean is None or wmean is None:
        return None
    if _is_artifact(bmean, wmean):
        return None
    z = _robust_z(bmean, bstd, wmean)
    rel = abs(wmean - bmean) / (abs(bmean) + 1e-9)
    if z >= Z_THRESHOLD and (rel >= REL_THRESHOLD or abs(wmean - bmean) > ABS_THRESHOLD):
        return z
    return None


def _kpi_family(kpi: str) -> str:
    """Coarse family of a metric name (cpu/disk/memory/network/other), for
    matching the anomalous family against a fault type. Token-aware to avoid
    substring false hits ('io' inside 'region'). Order: network, memory, disk,
    cpu (network's 'queue'/'retrans' would otherwise look disk/cpu-ish)."""
    import re
    k = kpi.lower()
    tokens = set(t for t in re.split(r'[._\-/ ]+', k) if t)

    def has_tok(*names):
        return any(n in tokens for n in names)

    def has_sub(*subs):
        return any(s in k for s in subs)

    if has_sub('network', 'packet', 'retrans', 'icmp') or has_tok(
        'net', 'tcp', 'ping', 'recv', 'send', 'rtt', 'queue', 'sockets'
    ):
        return 'network'
    if has_sub('memory', 'pgfault', 'pgfa', 'oom', 'heap') or has_tok('mem', 'rss', 'swap'):
        return 'memory'
    if has_sub('disk', 'await', 'iowait') or has_tok(
        'io', 'fs', 'rkb', 'wkb', 'block', 'rd', 'wr', 'dskread', 'dskwrite'
    ):
        return 'disk'
    if has_sub('cpu', 'cfs') or has_tok('load', 'processor', 'cpuutil'):
        return 'cpu'
    return 'other'


def _window_filter(time_field, start, end):
    return {
        'range': {
            time_field: {
                'gte': format_time_string(start),
                'lte': format_time_string(end),
                'format': 'strict_date_optional_time||epoch_millis',
            }
        }
    }


async def _safe_search(client, index: str, body: dict) -> dict:
    try:
        return await client.search(index=index, body=body)
    except RequestError as e:
        raise RuntimeError(f'Search failed: {getattr(e, "info", e)}') from e


def detect_layout(field_types: Dict[str, str], value_field: str, metric_name_field: str) -> str:
    """Return 'long' or 'wide' from the mapping alone.

    LONG = the metric value is in one column (``value_field``, numeric) and the
    metric identity is in a keyword field (``metric_name_field``). WIDE = no
    such pair; metric identity is encoded in the column names themselves.

    The decisive test is the PRESENCE of the (value, metric-name) pair — NOT the
    total count of numeric fields. Real OTel ss4o metrics are long but carry
    many numeric *dimension attributes* (ports, status codes, pid, cpu count),
    so a "few numeric fields => long" heuristic misclassifies them as wide and
    the wide path then finds nothing. As long as ``value_field`` is numeric and
    ``metric_name_field`` is a (keyword/text) field, treat it as long."""
    number_fields = get_number_fields(field_types)
    mn_type = field_types.get(metric_name_field)
    if value_field in number_fields and mn_type in ('keyword', 'text'):
        return 'long'
    return 'wide'


# ----------------------------------------------------------------------------
# Collection: long path produces {entity -> {metric: family}} for one dimension
# ----------------------------------------------------------------------------

async def _collect_long_dim(client, params, value_field, metric_name_field, group_field):
    """LONG path, one dimension: terms(group_field) x terms(metric_name) x value
    base/win stats. Returns {entity: {metric: family}} for anomalous metrics."""
    inner = {
        'base': {
            'filter': _window_filter(params.time_field, params.baseline_time_range_start, params.baseline_time_range_end),
            'aggs': {'s': {'extended_stats': {'field': value_field}}},
        },
        'win': {
            'filter': _window_filter(params.time_field, params.selection_time_range_start, params.selection_time_range_end),
            'aggs': {'s': {'extended_stats': {'field': value_field}}},
        },
    }
    body = {
        'size': 0,
        'aggs': {
            'entity': {
                'terms': {'field': group_field, 'size': ENTITY_TERMS_SIZE},
                'aggs': {'kpi': {'terms': {'field': metric_name_field, 'size': 1000}, 'aggs': inner}},
            }
        },
    }
    response = await _safe_search(client, params.index, body)
    buckets = response.get('aggregations', {}).get('entity', {}).get('buckets', [])
    out: Dict[str, Dict[str, tuple]] = {}
    for eb in buckets:
        ent = eb['key']
        for kb in eb.get('kpi', {}).get('buckets', []):
            z = _anomaly_z(kb.get('base', {}).get('s', {}), kb.get('win', {}).get('s', {}))
            if z is not None:
                out.setdefault(ent, {})[kb['key']] = (_kpi_family(kb['key']), z)
    return out


async def _collect_wide(client, params, number_fields, column_sep, candidate_set):
    """WIDE path: one base/win extended_stats per numeric column, entity parsed
    from the column-name prefix (``<entity><sep><metric>``), batched. Returns a
    single dimension {entity: {metric: family}} (the prefix dimension)."""
    col_entity = {}
    for col in number_fields:
        ent = col.split(column_sep, 1)[0] if column_sep in col else col
        if candidate_set is not None and ent not in candidate_set:
            continue
        col_entity[col] = ent
    cols = list(col_entity)
    out: Dict[str, Dict[str, tuple]] = {}
    base_f = _window_filter(params.time_field, params.baseline_time_range_start, params.baseline_time_range_end)
    win_f = _window_filter(params.time_field, params.selection_time_range_start, params.selection_time_range_end)
    for i in range(0, len(cols), WIDE_BATCH):
        chunk = cols[i:i + WIDE_BATCH]
        aggs = {}
        for col in chunk:
            safe = col.replace('.', '_DOT_')
            aggs[f'b_{safe}'] = {'filter': base_f, 'aggs': {'s': {'extended_stats': {'field': col}}}}
            aggs[f'w_{safe}'] = {'filter': win_f, 'aggs': {'s': {'extended_stats': {'field': col}}}}
        agg = (await _safe_search(client, params.index, {'size': 0, 'aggs': aggs})).get('aggregations', {})
        for col in chunk:
            safe = col.replace('.', '_DOT_')
            z = _anomaly_z(agg.get(f'b_{safe}', {}).get('s', {}), agg.get(f'w_{safe}', {}).get('s', {}))
            if z is not None:
                ent = col_entity[col]
                metric = col.split(column_sep, 1)[1] if column_sep in col else col
                out.setdefault(ent, {})[metric] = (_kpi_family(metric), z)
    return out


# ----------------------------------------------------------------------------
# Board building + separation
# ----------------------------------------------------------------------------

def _split_composite(anoms: Dict[str, Dict[str, tuple]], sep: str):
    """Given {composite_id: {metric: (fam, z)}}, return (node_anoms, leaf_anoms):
    node accrues every metric under its prefix, leaf keeps its own."""
    node: Dict[str, Dict[str, tuple]] = {}
    leaf: Dict[str, Dict[str, tuple]] = {}
    for cid, metrics in anoms.items():
        n, l = (cid.split(sep, 1) + [cid])[:2] if sep in cid else (cid, cid)
        for m, fz in metrics.items():
            node.setdefault(n, {})[m] = fz
            leaf.setdefault(l, {})[m] = fz
    return node, leaf


# Rank-score weights. The rank is the co-deviation COUNT — a root cause moves a
# coherent set of its OWN KPIs, whereas a victim shows one inflated symptom.
# Both weights below are DELIBERATELY 0 (rank == count). They are kept as tuning
# hooks but an offline A/B over a 30-case spread showed each HURTS top-1, which
# is what OpenRCA's strict (rank-1-only) metric scores:
#   - Z_WEIGHT (sum log1p z): top-1 15 -> 10. A single huge-z metric on a victim
#     then outranks a real cause's several moderate-z KPIs — i.e. it regresses
#     toward the loudest-single-metric failure mode this tool exists to avoid.
#   - FAM_WEIGHT (dominant-family fraction): top-1 14, helped cpu/disk causes but
#     hurt db/memory causes whose KPIs legitimately span families.
# Net: plain count is the most rank-1-robust. Leave at 0 unless re-validated.
Z_WEIGHT = 0.0
FAM_WEIGHT = 0.0


def _entity_score(metrics: Dict[str, tuple]):
    """Return (rank_score, count, families_counter, dominant_fraction)."""
    import math
    count = len(metrics)
    fams = Counter(fam for fam, _ in metrics.values())
    z_sum = sum(math.log1p(z) for _, z in metrics.values())
    # family concentration: fraction of anomalous KPIs in the single dominant
    # family, ignoring the catch-all `other` bucket (mixed/unclassified noise).
    classified = {f: n for f, n in fams.items() if f != 'other'}
    dom_frac = (max(classified.values()) / count) if (classified and count) else 0.0
    rank_score = count + Z_WEIGHT * z_sum + FAM_WEIGHT * dom_frac * count
    return rank_score, count, fams, dom_frac


def _build_board(anoms: Dict[str, Dict[str, tuple]], candidate_set, top_n) -> Tuple[List[dict], float]:
    """Rank entities by co-deviation count (see _entity_score); return
    (rows, separation).

    ``separation`` measures how decisively the #1 entity beats #2:
    ``(s1 - s2) / s1`` (1.0 = #2 has no anomalies; 0 = tied; defined as 1.0
    when only one entity is present). It is used to compare boards (which
    aggregation dimension localises most sharply). NOTE: it is deliberately
    top1-vs-top2, NOT top1/total — a top1/total ratio is inflated on boards
    with few entities, which would wrongly favour a sparse dimension over one
    where the real cause clearly dominates a crowded field."""
    rows = []
    for ent, metrics in anoms.items():
        if candidate_set is not None and ent not in candidate_set:
            continue
        score, count, fams, dom = _entity_score(metrics)
        rows.append({
            'entity': ent,
            'rankScore': round(score, 2),
            'anomalyScore': count,            # co-deviating KPI count (kept for readability)
            'families': dict(fams),
            'dominantFamilyFraction': round(dom, 2),
            'deviatingKpis': sorted(metrics.keys())[:15],
        })
    rows.sort(key=lambda r: r['rankScore'], reverse=True)
    if not rows:
        separation = 0.0
    elif len(rows) == 1:
        # one entity: nothing to separate from. Don't treat as maximally
        # decisive (that would let a sparse board win board comparison); a
        # lone weak signal is not strong localisation.
        separation = 0.0
    else:
        s1, s2 = rows[0]['rankScore'], rows[1]['rankScore']
        separation = ((s1 - s2) / s1) if s1 else 0.0
    return rows[:top_n], round(separation, 3)


async def execute_root_cause_ranking(
    client,
    params: AnalysisParameters,
    top_n: int = 10,
    group_fields: Optional[Sequence[str]] = None,
    metric_name_field: str = 'kpi_name',
    value_field: str = 'value',
    entity_split: Optional[str] = None,
    candidates: Optional[Sequence[str]] = None,
    layout: str = 'auto',
    column_sep: str = '_',
) -> dict:
    """Rank candidate entities by multi-metric joint anomaly score, one board
    per entity dimension.

    ``group_fields``: the entity dimension(s) to rank on (one board each), e.g.
    ['cmdb_id'] or ['k8s.node.name','k8s.pod.name','service.name']. LONG layout
    only — each must be a keyword field in the mapping. For WIDE layout the
    entity is parsed from the numeric column-name prefix and group_fields is
    ignored. Defaults to ['cmdb_id'] (long) when omitted.

    Returns ``{boards: {<dim>: {ranking:[...], separation: float}}, layout,
    mostSeparatedDimension, note}``. Each ranking row is
    ``{entity, rankScore, anomalyScore, families, dominantFamilyFraction,
    deviatingKpis}`` sorted by rankScore (currently == anomalyScore, the count
    of co-deviating metrics). ``separation`` per board = (s1-s2)/s1, how
    decisively #1 beats #2 — compare boards and trust the dimension with the
    highest separation as the level the fault originates at.

    ``entity_split`` (optional): for indices with a composite id packing a
    hierarchy (e.g. 'node-6.adservice-0'), derives a '<dim>:node' and
    '<dim>:leaf' board from each split dimension in addition to the raw one.

    ``candidates`` (optional): closed set of entity names to keep (drops
    unrelated tenants / noise; for WIDE also prunes queried columns).
    """
    candidate_set = {str(c) for c in candidates} if candidates else None
    field_types = await get_field_types(client, params.index)
    number_fields = get_number_fields(field_types)
    if not number_fields:
        raise RuntimeError('No numeric fields found in index; cannot rank entities.')

    resolved = layout if layout in ('long', 'wide') else detect_layout(
        field_types, value_field, metric_name_field
    )

    boards: Dict[str, dict] = {}

    if resolved == 'wide':
        anoms = await _collect_wide(client, params, number_fields, column_sep, candidate_set)
        ranking, sep = _build_board(anoms, candidate_set, top_n)
        boards['column-prefix'] = {'ranking': ranking, 'separation': sep}
        if entity_split:
            node_a, leaf_a = _split_composite(anoms, entity_split)
            boards['node'] = dict(zip(('ranking', 'separation'), _build_board(node_a, candidate_set, top_n)))
            boards['leaf'] = dict(zip(('ranking', 'separation'), _build_board(leaf_a, candidate_set, top_n)))
    else:
        if value_field not in number_fields or metric_name_field not in field_types:
            raise RuntimeError(
                f"long layout needs value_field '{value_field}' (numeric) and "
                f"metric_name_field '{metric_name_field}' (keyword) in the mapping."
            )
        dims = list(group_fields) if group_fields else ['cmdb_id']
        missing = [d for d in dims if d not in field_types]
        if missing:
            raise RuntimeError(f'group_fields not in mapping: {missing}. Available keyword '
                               f'fields can be read from IndexMappingTool.')
        for dim in dims:
            anoms = await _collect_long_dim(client, params, value_field, metric_name_field, dim)
            ranking, sep = _build_board(anoms, candidate_set, top_n)
            boards[dim] = {'ranking': ranking, 'separation': sep}
            if entity_split:
                node_a, leaf_a = _split_composite(anoms, entity_split)
                boards[f'{dim}:node'] = dict(zip(('ranking', 'separation'), _build_board(node_a, candidate_set, top_n)))
                boards[f'{dim}:leaf'] = dict(zip(('ranking', 'separation'), _build_board(leaf_a, candidate_set, top_n)))

    # Surface which board localises most sharply (highest #1-vs-#2 separation).
    best = max(boards.items(), key=lambda kv: kv[1]['separation'], default=(None, None))
    return {
        'layout': resolved,
        'boards': boards,
        'mostSeparatedDimension': best[0],
        'note': (
            'One board per entity dimension. Each entity is scored by how many of '
            'its metrics co-deviate from baseline (robust z, artifacts filtered) — '
            'a coherent multi-metric shift marks a root cause, a lone loud metric '
            'marks a victim. When multiple boards are present (composite ids: '
            'node vs leaf), inspect BOTH — `separation`/mostSeparatedDimension is '
            'only a weak hint for which level stands out and should not be trusted '
            'alone; the right level depends on the fault type (a host/node fault '
            'vs a container fault). Take the top candidate(s) from each board and '
            "decide using the fault type and each entity's `families`."
        ),
    }
