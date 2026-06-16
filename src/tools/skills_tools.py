# Copyright OpenSearch Contributors
# SPDX-License-Identifier: Apache-2.0

import logging
from .analysis.data_distribution import execute_data_distribution
from .analysis.data_fetching_helper import AnalysisParameters
from .analysis.log_pattern_analysis import execute_log_pattern_analysis
from .analysis.metric_change_analysis import execute_metric_change_analysis
from .analysis.root_cause_ranking import execute_root_cause_ranking
from .tool_logging import log_tool_error
from .tool_params import baseToolArgs
from .utils import format_json
from opensearch.client import get_opensearch_client
from pydantic import Field


logger = logging.getLogger(__name__)


class DataDistributionToolArgs(baseToolArgs):
    """Arguments for the DataDistributionTool."""

    index: str = Field(description='Target OpenSearch index name')
    selectionTimeRangeStart: str = Field(
        description='Start time for analysis period (format: yyyy-MM-dd HH:mm:ss)'
    )
    selectionTimeRangeEnd: str = Field(
        description='End time for analysis period (format: yyyy-MM-dd HH:mm:ss)'
    )
    timeField: str = Field(description='Date/time field for filtering(required)')
    baselineTimeRangeStart: str = Field(
        default='', description='Start time for baseline period (format: yyyy-MM-dd HH:mm:ss)'
    )
    baselineTimeRangeEnd: str = Field(
        default='', description='End time for baseline period (format: yyyy-MM-dd HH:mm:ss)'
    )
    size: int = Field(default=1000, description='Maximum number of documents to analyze')
    queryType: str = Field(default='dsl', description="Query type: 'dsl' (default) or 'ppl'")
    filter: str = Field(
        default='',
        description=(
            'Optional DSL filter clauses as JSON array. Target a business field '
            '(e.g. serviceName), NOT metadata fields like _id or _field_names. '
            'Example: [{"term":{"serviceName":"ts-auth-service"}}].'
        ),
    )
    dsl: str = Field(default='', description='Complete DSL query as JSON string')
    ppl: str = Field(
        default='', description='PPL query without time filtering (added automatically)'
    )


class MetricChangeAnalysisToolArgs(baseToolArgs):
    """Arguments for the MetricChangeAnalysisTool."""

    index: str = Field(description='Target OpenSearch index name')
    selectionTimeRangeStart: str = Field(
        description='Start of target period (format: yyyy-MM-dd HH:mm:ss)'
    )
    selectionTimeRangeEnd: str = Field(
        description='End of target period (format: yyyy-MM-dd HH:mm:ss)'
    )
    timeField: str = Field(description='Date/time field for filtering')
    baselineTimeRangeStart: str = Field(
        description='Start of baseline period (format: yyyy-MM-dd HH:mm:ss)'
    )
    baselineTimeRangeEnd: str = Field(
        description='End of baseline period (format: yyyy-MM-dd HH:mm:ss). Should be at or before selectionTimeRangeStart'
    )
    size: int = Field(
        default=1000,
        description='Maximum number of documents to analyze (default: 1000, max: 10000)',
    )
    topN: int = Field(
        default=10,
        description='Number of top fields to return, ranked by change score (default: 10)',
    )
    queryType: str = Field(
        default='dsl', description="Query type: 'ppl' or 'dsl' (default: 'dsl')"
    )
    filter: str = Field(
        default='',
        description=(
            'Optional DSL filter. Target a business field (e.g. serviceName), '
            'NOT metadata fields like _id or _field_names. '
            'Example: {"term":{"serviceName":"ts-auth-service"}}.'
        ),
    )
    dsl: str = Field(default='', description='Complete raw DSL query as JSON string (optional)')
    ppl: str = Field(
        default='', description='Complete PPL statement without time information (optional)'
    )
    groupBy: list[str] = Field(
        default_factory=list,
        description=(
            'Optional categorical keyword fields to bucket by before computing percentiles. '
            'Leave empty when the index has many numeric columns (metric identity is in the '
            'column name); pass dimensions like service_name / cmdb_id / kpi_name when there '
            'are few numeric columns so distinct services / hosts / KPIs are not blended. '
            'Never pass time/date fields. '
            'Output `field` becomes "<group>_<column>" (or "<g1>|<g2>_<column>" for multiple).'
        ),
    )


class RootCauseRankingToolArgs(baseToolArgs):
    """Arguments for the RootCauseRankingTool."""

    index: str = Field(description='Target OpenSearch metric index (long- or wide-format)')
    selectionTimeRangeStart: str = Field(
        description='Start of anomaly window (epoch seconds/ms or yyyy-MM-dd HH:mm:ss)'
    )
    selectionTimeRangeEnd: str = Field(description='End of anomaly window')
    baselineTimeRangeStart: str = Field(
        description='Start of baseline window (a quiet period before the anomaly)'
    )
    baselineTimeRangeEnd: str = Field(description='End of baseline window')
    timeField: str = Field(description='Date/time field for filtering (confirm from the mapping)')
    layout: str = Field(
        default='auto',
        description=(
            "Index layout: 'auto' (default, detected from the mapping), 'long' "
            '(metric name in a keyword field, value in one column), or '
            "'wide' (many numeric columns, metric identity in the column name)."
        ),
    )
    groupFields: list[str] = Field(
        default_factory=list,
        description=(
            'LONG only: entity dimension(s) to rank on — ONE board per field. e.g. '
            "['cmdb_id'] or OTel resource attrs ['k8s.node.name','k8s.pod.name',"
            "'service.name']. Each must be a keyword field in the mapping (check "
            'IndexMappingTool first). Defaults to [cmdb_id]. Ignored for WIDE indices '
            '(entity parsed from column-name prefix).'
        ),
    )
    metricNameField: str = Field(
        default='kpi_name', description='LONG only: keyword field holding the metric name'
    )
    valueField: str = Field(
        default='value', description='LONG only: numeric column holding the metric value'
    )
    columnSep: str = Field(
        default='_',
        description=(
            "WIDE only: separator splitting a numeric column name into "
            "<entity><sep><metric> (e.g. '_' for `ts-auth-service_container-cpu-...`)."
        ),
    )
    entitySplit: str = Field(
        default='',
        description=(
            "Optional: separator for a composite id that packs a hierarchy in ONE field "
            "(e.g. '.' for `node-6.adservice-0`). Adds node-level and leaf-level boards. "
            'Leave empty when levels are separate fields — use groupFields for those.'
        ),
    )
    topN: int = Field(default=10, description='Number of top entities to return per board')
    candidates: list[str] = Field(
        default_factory=list,
        description=(
            'Optional closed set of component names to rank. Entities present in the '
            'index but outside this set (noise sources, unrelated tenants) are dropped. '
            'Pass the candidate component list when you have one; omit to rank all.'
        ),
    )


class LogPatternAnalysisToolArgs(baseToolArgs):
    """Arguments for the LogPatternAnalysisTool."""

    index: str = Field(description='Target OpenSearch index name containing log data')
    logFieldName: str = Field(description='Field containing raw log messages to analyze')
    selectionTimeRangeStart: str = Field(
        description='Start time for analysis target period (format: yyyy-MM-dd HH:mm:ss)'
    )
    selectionTimeRangeEnd: str = Field(
        description='End time for analysis target period (format: yyyy-MM-dd HH:mm:ss)'
    )
    timeField: str = Field(description='Date/time field for time-based filtering(required)')
    traceFieldName: str = Field(
        default='', description='Field for trace/correlation ID (optional)'
    )
    baseTimeRangeStart: str = Field(
        default='',
        description='Start time for baseline comparison period (format: yyyy-MM-dd HH:mm:ss)',
    )
    baseTimeRangeEnd: str = Field(
        default='',
        description='End time for baseline comparison period (format: yyyy-MM-dd HH:mm:ss)',
    )
    filter: str = Field(
        default='',
        description="PPL boolean expression to filter logs (e.g. serviceName='ts-auth-service')",
    )


async def data_distribution_tool(args: DataDistributionToolArgs) -> list[dict]:
    """Analyze data distribution over time ranges."""
    try:
        params = AnalysisParameters(
            {
                'index': args.index,
                'timeField': args.timeField,
                'selectionTimeRangeStart': args.selectionTimeRangeStart,
                'selectionTimeRangeEnd': args.selectionTimeRangeEnd,
                'baselineTimeRangeStart': args.baselineTimeRangeStart,
                'baselineTimeRangeEnd': args.baselineTimeRangeEnd,
                'size': str(args.size),
                'queryType': args.queryType,
                'filter': args.filter,
                'dsl': args.dsl,
                'ppl': args.ppl,
            }
        )
        params.validate()

        async with get_opensearch_client(args) as client:
            result = await execute_data_distribution(client, params)

        formatted = format_json(result)
        return [{'type': 'text', 'text': f'DataDistributionTool result:\n{formatted}'}]

    except Exception as e:
        return log_tool_error('DataDistributionTool', e, 'executing DataDistributionTool')


async def metric_change_analysis_tool(args: MetricChangeAnalysisToolArgs) -> list[dict]:
    """Analyze metric changes by comparing percentile distributions between time periods."""
    try:
        if not args.index or not args.selectionTimeRangeStart or not args.selectionTimeRangeEnd:
            raise ValueError(
                'Missing required parameters: index, selectionTimeRangeStart, selectionTimeRangeEnd'
            )
        if not args.baselineTimeRangeStart or not args.baselineTimeRangeEnd:
            raise ValueError(
                'Missing required parameters: baselineTimeRangeStart, baselineTimeRangeEnd'
            )

        params = AnalysisParameters(
            {
                'index': args.index,
                'timeField': args.timeField,
                'selectionTimeRangeStart': args.selectionTimeRangeStart,
                'selectionTimeRangeEnd': args.selectionTimeRangeEnd,
                'baselineTimeRangeStart': args.baselineTimeRangeStart,
                'baselineTimeRangeEnd': args.baselineTimeRangeEnd,
                'size': str(args.size),
                'queryType': args.queryType,
                'filter': args.filter,
                'dsl': args.dsl,
                'ppl': args.ppl,
            }
        )
        params.validate()

        top_n = args.topN if args.topN > 0 else 10

        async with get_opensearch_client(args) as client:
            result = await execute_metric_change_analysis(
                client, params, top_n, group_by=args.groupBy or None
            )

        formatted = format_json(result)
        return [{'type': 'text', 'text': f'MetricChangeAnalysisTool result:\n{formatted}'}]

    except Exception as e:
        return log_tool_error('MetricChangeAnalysisTool', e, 'executing MetricChangeAnalysisTool')


async def root_cause_ranking_tool(args: RootCauseRankingToolArgs) -> list[dict]:
    """Rank candidate components by joint multi-KPI anomaly score."""
    try:
        if not args.index or not args.selectionTimeRangeStart or not args.selectionTimeRangeEnd:
            raise ValueError(
                'Missing required parameters: index, selectionTimeRangeStart, selectionTimeRangeEnd'
            )
        if not args.baselineTimeRangeStart or not args.baselineTimeRangeEnd:
            raise ValueError(
                'Missing required parameters: baselineTimeRangeStart, baselineTimeRangeEnd'
            )

        params = AnalysisParameters(
            {
                'index': args.index,
                'timeField': args.timeField,
                'selectionTimeRangeStart': args.selectionTimeRangeStart,
                'selectionTimeRangeEnd': args.selectionTimeRangeEnd,
                'baselineTimeRangeStart': args.baselineTimeRangeStart,
                'baselineTimeRangeEnd': args.baselineTimeRangeEnd,
            }
        )
        params.validate()

        top_n = args.topN if args.topN > 0 else 10

        async with get_opensearch_client(args) as client:
            result = await execute_root_cause_ranking(
                client,
                params,
                top_n=top_n,
                group_fields=args.groupFields or None,
                metric_name_field=args.metricNameField or 'kpi_name',
                value_field=args.valueField or 'value',
                entity_split=args.entitySplit or None,
                candidates=args.candidates or None,
                layout=args.layout or 'auto',
                column_sep=args.columnSep or '_',
            )

        formatted = format_json(result)
        return [{'type': 'text', 'text': f'RootCauseRankingTool result:\n{formatted}'}]

    except Exception as e:
        return log_tool_error('RootCauseRankingTool', e, 'executing RootCauseRankingTool')


async def log_pattern_analysis_tool(args: LogPatternAnalysisToolArgs) -> list[dict]:
    """Analyze log patterns in the specified index."""
    try:
        if (
            not args.index
            or not args.logFieldName
            or not args.selectionTimeRangeStart
            or not args.selectionTimeRangeEnd
        ):
            raise ValueError(
                'Missing required parameters: index, logFieldName, selectionTimeRangeStart, selectionTimeRangeEnd'
            )

        async with get_opensearch_client(args) as client:
            result = await execute_log_pattern_analysis(
                client,
                index=args.index,
                time_field=args.timeField or '@timestamp',
                log_field_name=args.logFieldName,
                trace_field_name=args.traceFieldName or '',
                base_time_range_start=args.baseTimeRangeStart or '',
                base_time_range_end=args.baseTimeRangeEnd or '',
                selection_time_range_start=args.selectionTimeRangeStart,
                selection_time_range_end=args.selectionTimeRangeEnd,
                filter_expr=args.filter or '',
            )

        formatted = format_json(result)
        return [{'type': 'text', 'text': f'LogPatternAnalysisTool result:\n{formatted}'}]

    except Exception as e:
        return log_tool_error('LogPatternAnalysisTool', e, 'executing LogPatternAnalysisTool')


SKILLS_TOOLS_REGISTRY = {
    'DataDistributionTool': {
        'display_name': 'DataDistributionTool',
        'description': (
            'Analyzes the frequency distribution of categorical field values (e.g. service names, '
            'error codes, status values) and identifies which values shifted most between a baseline '
            'and an anomaly window. Provide a baseline time range to get a ranked list of field-value '
            'changes sorted by divergence score; omit baseline for a single-window frequency snapshot. '
            'Works on any index with keyword/boolean/numeric fields. '
            'Note: this tool measures value frequency changes, NOT latency or duration. '
            'A service appearing more frequently in traces does not necessarily mean it is the root cause '
            '— always cross-check with latency data (e.g. SearchIndexTool sorted by duration).'
        ),
        'input_schema': DataDistributionToolArgs.model_json_schema(),
        'function': data_distribution_tool,
        'args_model': DataDistributionToolArgs,
        'min_version': '1.0.0',
        'http_methods': 'POST',
    },
    'LogPatternAnalysisTool': {
        'display_name': 'LogPatternAnalysisTool',
        'description': (
            'Clusters raw log messages into patterns using ML, then highlights which patterns '
            'are new or surging compared to a baseline period. Supports three modes: '
            '(1) Insight mode (no baseline): extracts and ranks all patterns in the target window; '
            '(2) Diff mode (with baseline, no trace): shows patterns that appeared or surged; '
            '(3) Sequence mode (with baseline + traceFieldName): finds anomalous request sequences. '
            'Useful for discovering error patterns without knowing specific keywords upfront.'
        ),
        'input_schema': LogPatternAnalysisToolArgs.model_json_schema(),
        'function': log_pattern_analysis_tool,
        'args_model': LogPatternAnalysisToolArgs,
        'min_version': '2.19.0',
        'http_methods': 'POST',
    },
    'RootCauseRankingTool': {
        'display_name': 'RootCauseRankingTool',
        'description': (
            'Finds WHICH entity (service/host/pod/node/DB) is the root cause from metrics, '
            'by ranking each entity on how many of its OWN metrics deviate from a baseline '
            'window together (robust z-score, artifacts filtered). A root cause shows a '
            'coherent multi-metric shift; a downstream victim shows one loud metric. '
            'Use this for COMPONENT localisation — especially when the loudest metric or '
            'slowest trace keeps pointing at a victim, or the fault may be at host/node '
            'level. (Contrast: MetricChangeAnalysisTool finds the single biggest-moving '
            'METRIC, useful once the component is known.) '
            'Usage: check IndexMappingTool first for the time field and entity field(s); '
            'pass group_fields (entity dimensions to rank, one board each, e.g. '
            "['cmdb_id'] or ['k8s.node.name','k8s.pod.name','service.name']), a baseline "
            'window (quiet, before) and selection window (during). Optionally pass '
            'candidates=[...] to restrict ranking to a known subset. Read the board with '
            'the highest `concentration` (mostConcentratedDimension) as the level the fault '
            "originates at; its top entity is the prime suspect, and that entity's "
            '`families` indicate the fault dimension (cpu/disk/memory/network) to confirm '
            'next. Layout auto-detected; times accept epoch or "yyyy-MM-dd HH:mm:ss".'
        ),
        'input_schema': RootCauseRankingToolArgs.model_json_schema(),
        'function': root_cause_ranking_tool,
        'args_model': RootCauseRankingToolArgs,
        'min_version': '1.0.0',
        'http_methods': 'POST',
    },
    'MetricChangeAnalysisTool': {
        'display_name': 'MetricChangeAnalysisTool',
        'description': (
            'Compares percentile distributions (P50, P90) of ALL numeric fields between a baseline '
            'and an anomaly window, then returns the top fields ranked by change score. '
            'Provide two short time windows of similar duration (e.g. 15-30 min each): '
            'one before the anomaly (baseline) and one during (selection). '
            'Returns changeScore, P50/P90 values, and log-ratios for each field. '
            'Every result also includes a timestamp indicating when the analysis was performed. '
            'IMPORTANT: ALWAYS pass timeField. Discover the time field first, being sure to find '
            'the correct field. Omitting timeField, or passing a field that is '
            "absent from the index, causes a 'No data found' error and leads to a wrong "
            'conclusion.'
        ),
        'input_schema': MetricChangeAnalysisToolArgs.model_json_schema(),
        'function': metric_change_analysis_tool,
        'args_model': MetricChangeAnalysisToolArgs,
        'min_version': '1.0.0',
        'http_methods': 'POST',
    },
}
