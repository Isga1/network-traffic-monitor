"""Packet-based distribution summaries survive raw capture/index cleanup."""
import json
from typing import Literal

from fastapi import APIRouter, Query

from ..http_utils import APIError, normalize_ip
from ..ingest.local_addresses import canonical_ips
from ..models import Direction
from .api import packet_boundary

CATEGORY_ORDER = ('DNS', 'HTTP', 'QUIC', 'TLS', 'TCP', 'UDP', 'ICMP', 'ARP', 'OTHER', 'UNKNOWN')
MAX_FRAME_LENGTH_BINS = 4096
INSIGHT_COLUMNS = "protocols,protocol,source_ip,destination_ip,source_port,destination_port,transport_protocol,frame_length"


def parse_temporary_ips(value):
    if value is None:
        return []
    addresses = [item.strip() for item in value.split(",")]
    if len(addresses) > 64 or not all(addresses):
        raise APIError(422, "INVALID_IP", "临时本机 IP 须为 1 至 64 个地址，用逗号分隔")
    return canonical_ips(addresses)


def temporary_packet_source(source, args, addresses):
    """Project a query-only direction before filtering, without updating packet or segment snapshots."""
    return f"""
        WITH local_ips AS (SELECT value FROM json_each(?)),
        endpoints AS (
            SELECT capture_id,time_seconds,time_nanoseconds,{INSIGHT_COLUMNS},
                source_ip IN local_ips AS src_local, destination_ip IN local_ips AS dst_local
            FROM ({source})
        )
        SELECT capture_id,time_seconds,time_nanoseconds,{INSIGHT_COLUMNS},
            CASE WHEN src_local AND NOT dst_local THEN 'outbound'
                 WHEN dst_local AND NOT src_local THEN 'inbound'
                 ELSE 'unknown' END AS direction
        FROM endpoints
    """, [json.dumps(addresses), *args]


def classify_stack(protocols):
    layers = set(filter(None, protocols.lower().split(':')))
    for category, names in (
        ('DNS', {'dns', 'mdns'}), ('HTTP', {'http', 'http2', 'http3'}), ('QUIC', {'quic'}),
        ('TLS', {'tls', 'ssl'}), ('TCP', {'tcp'}), ('UDP', {'udp'}), ('ICMP', {'icmp', 'icmpv6'}), ('ARP', {'arp'}),
    ):
        if layers & names:
            return category
    return 'OTHER' if layers - {'eth', 'ethertype', 'null', 'raw', 'sll', 'sll2', 'data', '_ws.malformed'} else 'UNKNOWN'


def exclusive_distribution(stacks):
    counts = {name: {'name': name, 'packet_count': 0, 'byte_count': 0} for name in CATEGORY_ORDER}
    for stack in stacks:
        row = counts[classify_stack(stack['protocols'])]
        row['packet_count'] += stack['packet_count']
        row['byte_count'] += stack['byte_count']
    return list(counts.values())


def aggregate_packets(connection, capture_id, where='capture_id=?', parameters=None, local_ips=None, *, temporary_ips=None):
    parameters = parameters if parameters is not None else [capture_id]
    source = "packets"
    if temporary_ips:
        projection, args = temporary_packet_source("SELECT * FROM packets", (), temporary_ips)
        parameters = [*args, *parameters]
        source = f"({projection})"
        local_ips = temporary_ips
    elif local_ips is None:
        capture = connection.execute('SELECT local_ips FROM captures WHERE id=?', (capture_id,)).fetchone()
        local_ips = json.loads(capture['local_ips'])
    totals = connection.execute(f'SELECT COUNT(*) AS packets,COALESCE(SUM(frame_length),0) AS bytes FROM {source} WHERE {where}', parameters).fetchone()
    stacks = [dict(row) for row in connection.execute(
        f'SELECT protocols,protocol,COUNT(*) AS packet_count,SUM(frame_length) AS byte_count FROM {source} WHERE {where} GROUP BY protocols,protocol', parameters)]
    remote_where = f"({where}) AND direction IN ('inbound','outbound') AND source_ip IS NOT NULL AND destination_ip IS NOT NULL"
    expression = "CASE direction WHEN 'outbound' THEN destination_ip ELSE source_ip END"
    hosts = [dict(row) for row in connection.execute(
        f"SELECT {expression} AS name,COUNT(*) AS packet_count,SUM(frame_length) AS byte_count "
        f"FROM {source} WHERE {remote_where} GROUP BY name", parameters)]
    port_expression = "CASE direction WHEN 'outbound' THEN destination_port ELSE source_port END"
    ports = [dict(row) for row in connection.execute(
        f"SELECT transport_protocol || '/' || ({port_expression}) AS name,COUNT(*) AS packet_count,SUM(frame_length) AS byte_count "
        f"FROM {source} WHERE {remote_where} AND source_port IS NOT NULL AND destination_port IS NOT NULL GROUP BY name", parameters)]
    remote_packets = sum(row['packet_count'] for row in hosts)
    remote_bytes = sum(row['byte_count'] for row in hosts)
    return {'capture_id': capture_id, 'total_packet_count': totals['packets'], 'total_byte_count': totals['bytes'],
            'protocol_stacks': stacks, 'remote_hosts': hosts, 'remote_ports': ports,
            'remote_packet_count': remote_packets, 'remote_byte_count': remote_bytes,
            'unassigned_packet_count': totals['packets'] - remote_packets,
            'local_ips': local_ips, 'byte_basis': 'frame.len', 'population': 'all_captured_frames'}


def save_insights(connection, capture_id, summary=None):
    if summary is None:
        summary = aggregate_packets(connection, capture_id)
        lengths = frame_length_counts(connection, capture_id)
        if lengths is not None:
            summary['frame_lengths'] = lengths
    capture = connection.execute('SELECT total_packet_count,total_byte_count FROM captures WHERE id=?', (capture_id,)).fetchone()
    if (summary['total_packet_count'], summary['total_byte_count']) != tuple(capture):
        raise ValueError('Packet index and capture totals differ; refusing incomplete distribution')
    connection.execute('INSERT OR REPLACE INTO capture_insights VALUES (?,?)', (capture_id, json.dumps(summary, ensure_ascii=False)))
    return summary


def frame_length_counts(connection, capture_id):
    rows = connection.execute(
        "SELECT frame_length,COUNT(*) FROM packets WHERE capture_id=? GROUP BY frame_length LIMIT ?",
        (capture_id, MAX_FRAME_LENGTH_BINS + 1),
    ).fetchall()
    return [tuple(row) for row in rows] if len(rows) <= MAX_FRAME_LENGTH_BINS else None


def ensure_saved_insights(connection, capture_id):
    exists = connection.execute('SELECT 1 FROM capture_insights WHERE capture_id=?', (capture_id,)).fetchone()
    capture = connection.execute('SELECT status,packet_index_status FROM captures WHERE id=?', (capture_id,)).fetchone()
    if not exists and capture and capture['status'] == 'completed' and capture['packet_index_status'] == 'ready':
        save_insights(connection, capture_id)


def protocol_hierarchy(stacks):
    hierarchy = {}
    for stack in stacks:
        path = []
        for layer in filter(None, stack['protocols'].split(':')):
            parent = ':'.join(path) or None
            path.append(layer)
            key = ':'.join(path)
            row = hierarchy.setdefault(key, {'path': key, 'name': layer, 'parent': parent, 'depth': len(path) - 1, 'packet_count': 0, 'byte_count': 0})
            row['packet_count'] += stack['packet_count']
            row['byte_count'] += stack['byte_count']
    return sorted(hierarchy.values(), key=lambda row: row['path'])


def create_insights_router(database, completed_capture):
    router = APIRouter(prefix='/api/v1/captures', tags=['协议与端点统计'])

    @router.get('/{capture_id}/insights')
    def insights(capture_id: str, metric: Literal['packets', 'bytes'] = 'bytes', top_n: int = Query(10, ge=1, le=50),
                 temporary_local_ips: str | None = Query(None, max_length=3072),
                 ip: str | None = None, port: int | None = Query(None, ge=0, le=65535),
                 protocol: str | None = Query(None, min_length=1, max_length=64, pattern=r'^[a-zA-Z0-9_.-]+$'),
                 direction: Direction | None = None, start: str | None = Query(None, max_length=40), end: str | None = Query(None, max_length=40)):
        capture = completed_capture(capture_id)
        temporary_ips = parse_temporary_ips(temporary_local_ips)
        low, high = packet_boundary(start), packet_boundary(end)
        if low is not None and high is not None and low >= high:
            raise APIError(422, 'INVALID_TIME_RANGE', 'start 必须早于 end（end 不包含）')
        conditions, parameters = ['capture_id=?'], [capture_id]
        if ip is not None:
            address = normalize_ip(ip)
            conditions.append('(source_ip=? OR destination_ip=?)')
            parameters.extend((address, address))
        if port is not None:
            conditions.append('(source_port=? OR destination_port=?)')
            parameters.extend((port, port))
        if protocol is not None:
            conditions.append("(instr(':' || protocols || ':', ':' || ? || ':')>0 OR lower(protocol)=?)")
            parameters.extend((protocol.lower(), protocol.lower()))
        if direction is not None:
            conditions.append('direction=?')
            parameters.append(direction)
        for boundary, comparison in ((low, '>='), (high, '<')):
            if boundary is not None:
                conditions.append(f'(time_seconds,time_nanoseconds) {comparison} (?,?)')
                parameters.extend(boundary)
        filtered = len(conditions) > 1
        with database.connect() as connection:
            if filtered or temporary_ips:
                if capture['packet_index_status'] != 'ready':
                    raise APIError(410, 'INSIGHTS_FILTER_UNAVAILABLE', '逐包索引不可用，无法重新筛选或重算远端，仍可查看已保存的整批分布和 Top N')
                result = aggregate_packets(connection, capture_id, ' AND '.join(conditions), parameters, temporary_ips=temporary_ips)
            else:
                ensure_saved_insights(connection, capture_id)
                saved = connection.execute('SELECT summary_json FROM capture_insights WHERE capture_id=?', (capture_id,)).fetchone()
                if not saved:
                    raise APIError(409 if capture['packet_index_status'] in ('pending','indexing') else 410,
                                   'INSIGHTS_UNAVAILABLE', '该历史批次尚无协议分布；需要原包及完整逐包索引才能补建')
                result = json.loads(saved['summary_json'])
                result.pop('frame_lengths', None)
        result['temporary_local_ips'] = temporary_ips
        result['local_networks'] = [] if temporary_ips else json.loads(capture['local_networks'])
        column = 'packet_count' if metric == 'packets' else 'byte_count'
        hierarchy = protocol_hierarchy(result['protocol_stacks'])
        top_hosts = sorted(result['remote_hosts'], key=lambda row: (-row[column], row['name']))[:top_n]
        top_ports = sorted(result['remote_ports'], key=lambda row: (-row[column], row['name']))[:top_n]
        def remainder(field, top):
            overflow = result.get("dimension_overflow", {}).get(field, {})
            return {name: sum(row[name] for row in result[field]) - sum(row[name] for row in top) + overflow.get(name, 0)
                    for name in ("packet_count", "byte_count")}
        return {**result, 'remote_hosts': top_hosts, 'remote_ports': top_ports,
                'distribution': exclusive_distribution(result['protocol_stacks']),
                'classification_order': CATEGORY_ORDER, 'classification_version': 'p20-v1', 'distribution_exclusive': True,
                'remote_hosts_remainder': remainder('remote_hosts', top_hosts),
                'remote_ports_remainder': remainder('remote_ports', top_ports),
                'hierarchy': hierarchy, 'hierarchy_nonexclusive': True, 'filtered': filtered, 'metric': metric, 'top_n': top_n,
                'capture_total_packet_count': capture['total_packet_count'], 'capture_total_byte_count': capture['total_byte_count']}

    return router
