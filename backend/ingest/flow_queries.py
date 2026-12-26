"""Packet-based flow counts for both physical and logical capture windows."""

from ..http_utils import utc


def window_flows(where):
    return f"""
        SELECT MIN(f.id) AS flow_id,f.protocol,f.a_ip,f.a_port,f.b_ip,f.b_port,
            MIN(p.time_seconds+p.time_nanoseconds/1000000000.0) AS start_time,
            MAX(p.time_seconds+p.time_nanoseconds/1000000000.0) AS end_time,
            SUM(p.source_ip=f.a_ip AND p.source_port=f.a_port) AS a_to_b_packets,
            SUM(CASE WHEN p.source_ip=f.a_ip AND p.source_port=f.a_port THEN p.frame_length ELSE 0 END) AS a_to_b_bytes,
            SUM(NOT (p.source_ip=f.a_ip AND p.source_port=f.a_port)) AS b_to_a_packets,
            SUM(CASE WHEN NOT (p.source_ip=f.a_ip AND p.source_port=f.a_port) THEN p.frame_length ELSE 0 END) AS b_to_a_bytes,
            COUNT(*) AS packet_count,SUM(p.frame_length) AS byte_count,
            CASE WHEN COUNT(DISTINCT NULLIF(f.direction,'unknown'))=1
                THEN MAX(NULLIF(f.direction,'unknown')) ELSE 'unknown' END AS direction
        FROM (SELECT * FROM packets WHERE {where}) p JOIN flows f ON f.id=p.flow_id
        GROUP BY f.protocol,f.a_ip,f.a_port,f.b_ip,f.b_port
    """


def flow_page(connection, query, parameters, ordering, limit, offset):
    rows = connection.execute(
        f"SELECT *,COUNT(*) OVER() AS result_count FROM ({query}) ORDER BY {ordering} LIMIT ? OFFSET ?",
        [*parameters, limit, offset],
    ).fetchall()
    total = rows[0]["result_count"] if rows else (
        connection.execute(f"SELECT COUNT(*) FROM ({query})", parameters).fetchone()[0] if offset else 0
    )
    items = []
    for row in rows:
        item = dict(row)
        item.pop("result_count")
        item.update(start_time=utc(row["start_time"]), end_time=utc(row["end_time"]))
        items.append(item)
    return {"items": items, "total": total, "limit": limit, "offset": offset}
