"""Exact window statistics from immutable capture rollups and packet edges."""

import hashlib
import json
import math
from collections import defaultdict

from ..http_utils import APIError, ip_condition, normalize_ip, utc
from ..packets.api import packet_summary
from ..packets.insights import INSIGHT_COLUMNS, temporary_packet_source


FILTER_FIELDS = ("ip", "port", "protocol", "direction", "flow_id")
FLOW_KEY = "protocol,a_ip,a_port,b_ip,b_port"
FLOW_COLUMNS = (
    "flow_id,protocol,a_ip,a_port,b_ip,b_port,start_time,end_time,"
    "a_to_b_packets,a_to_b_bytes,b_to_a_packets,b_to_a_bytes,packet_count,byte_count,direction"
)
FLOW_FIELDS = FLOW_COLUMNS.split(",")
FLOW_CACHE_ROWS = 4096


def epoch(pair):
    return pair[0] + pair[1] / 1e9 if pair is not None else None


def whole_capture(row, low, high):
    # REAL timestamps can round across an exact nanosecond boundary.
    first, last = row["start_time"], row["end_time"]
    return ((low is None or first is not None and math.nextafter(first, -math.inf) >= epoch(low))
            and (high is None or last is not None and math.nextafter(last, math.inf) < epoch(high)))


def captures_in(ids):
    return "capture_id IN (SELECT value FROM json_each(?))", [json.dumps(ids)]


def time_clause(low, high):
    clauses, args = [], []
    for bound, operator in ((low, ">="), (high, "<")):
        if bound is not None:
            clauses.append(f"(time_seconds,time_nanoseconds){operator}(?,?)")
            args.extend(bound)
    return clauses, args


class Window:
    def __init__(self, scope, connection):
        self.scope, self.c = scope, connection
        self.compact = scope.db.compact
        self.timing, self.cache = scope.timing, scope.db.analysis_cache
        self.low, self.high = scope.low, scope.high
        snapshots = {row["local_ips"] for row in scope.segments if row["local_ips"] is not None}
        self.local_ips = sorted({address for snapshot in snapshots for address in json.loads(snapshot)})
        self.multiple_local_snapshots = len(snapshots) > 1
        self.whole, self.edges, self.captures = [], [], {}
        self.spans = {}
        filters = ["monitor_id=?", "status='completed'", "metadata_available=1", "packet_index_status='ready'",
                   "total_packet_count>0"]
        args = [scope.job_id]
        if self.low is not None:
            filters.append("end_time>=?")
            args.append(self.low[0])
        if self.high is not None:
            filters.append("start_time<=?")
            args.append(self.high[0] + bool(self.high[1]))
        with self.timing.measure("segments"):
            rows = self.c.execute(
                """SELECT id,start_time,end_time,total_packet_count,total_byte_count,analyzed_packet_count,
                    analyzed_byte_count,local_ips,completed_at,retention_mask,raw_path,raw_layer,raw_snaplen
                    FROM captures WHERE """ + " AND ".join(filters), args,
            )
            for row in rows:
                cid = row["id"]
                if whole_capture(row, self.low, self.high):
                    self.whole.append(cid)
                else:
                    first = self.capture_stamp(cid, "ASC") if self.low is not None or self.high is not None else None
                    last = self.capture_stamp(cid, "DESC") if first else None
                    if first is None or (self.low is not None and last < self.low) or (self.high is not None and first >= self.high):
                        continue
                    if (self.low is None or first >= self.low) and (self.high is None or last < self.high):
                        self.whole.append(cid)
                    else:
                        self.edges.append(cid)
                self.captures[cid] = row
            # A published capture is immutable. The ordered intersection is a
            # scoped data version, independent of publication outside the range.
            retained = tuple(tuple(self.captures[cid]) for cid in sorted(self.captures))
            self.version = self.revision(retained)
        self.bounds, self.bound_args = time_clause(self.low, self.high)

    def retained(self, kind, filters=None):
        """Extend only this resource's window. Never make packet-only operations see rollups."""
        if kind == "flows" and self.filters(filters or {})[2] is None:
            return set()
        if kind == "insights" and self.filters(filters or {})[0]:
            return set()
        extra = {}
        for row in self.scope.segments:
            cid = row["capture_id"]
            if not cid or row["packet_index_status"] == "ready" or not whole_capture(row, self.low, self.high):
                continue
            if kind != "insights" and not row["metadata_available"]:
                continue
            elif kind == "ips" and row["total_packet_count"] != row["analyzed_packet_count"]:
                # Unclassified frames cannot be reconstructed from the five-tuples.
                continue
            extra[cid] = row
        if kind == "insights" and extra:
            condition, args = captures_in(list(extra))
            extra = {r[0]: extra[r[0]] for r in self.c.execute(
                f"SELECT capture_id FROM capture_insights WHERE {condition}", args)}
        if extra:
            self.whole.extend(extra)
            self.captures.update(extra)
            self.version = self.revision((self.version, kind, sorted(extra)))
        return set(extra)

    def capture_stamp(self, cid, order):
        row = self.c.execute(
            "SELECT time_seconds,time_nanoseconds FROM packets WHERE capture_id=? "
            f"ORDER BY time_seconds {order},time_nanoseconds {order} LIMIT 1", (cid,),
        ).fetchone()
        return tuple(row) if row else None

    @staticmethod
    def revision(rows):
        return hashlib.blake2b(repr(rows).encode(), digest_size=16).digest()

    def key(self, resource, *filters):
        # The cache belongs to the node database. Remote annotations are added
        # after reading its results, using the requesting Panel's address book.
        return (self.scope.job_id, self.low, self.high, self.version, self.scope.retention_version,
                tuple(self.local_ips), resource, filters)

    def filter_values(self, filters):
        return tuple(filters.get(key) or "" for key in (*FILTER_FIELDS, "ip_side"))

    def where(self, ids, extra=(), values=()):
        if not ids:
            return "0", []
        select, args = captures_in(ids)
        return " AND ".join((select, *self.bounds, *extra)), [*args, *self.bound_args, *values]

    def packet_sources(self, ids, extra=(), values=(), columns="p.*"):
        statements, args = [], []
        selected = set(ids)
        whole = [cid for cid in self.whole if cid in selected]
        partial = [cid for cid in self.edges if cid in selected]
        if whole and self.compact:
            where = " WHERE " + " AND ".join(extra) if extra else ""
            statements.append(f"SELECT {columns} FROM json_each(?) x CROSS JOIN packets p ON p.capture_id=x.value{where}")
            args.extend((json.dumps(whole), *values))
        elif whole:
            dense = []
            if sum(self.captures[cid]["total_packet_count"] for cid in whole) >= 200_000:
                dense = [cid for cid in whole if self.packet_span(cid)]
            where = " WHERE " + " AND ".join(extra) if extra else ""
            if dense:
                spans = [(cid, *self.spans[cid]) for cid in dense]
                statements.append(f"""SELECT {columns}
                    FROM (SELECT json_extract(value,'$[0]') AS cid,json_extract(value,'$[1]') AS first,
                        json_extract(value,'$[2]') AS last FROM json_each(?)) x
                    CROSS JOIN packets p NOT INDEXED ON p.rowid BETWEEN x.first AND x.last AND p.capture_id=x.cid
                    {where}""")
                args.extend((json.dumps(spans), *values))
            dense_ids = set(dense)
            sparse = [cid for cid in whole if cid not in dense_ids]
            if sparse:
                statements.append(
                    f"SELECT {columns} FROM json_each(?) x CROSS JOIN packets p INDEXED BY sqlite_autoindex_packets_1 "
                    f"ON p.capture_id=x.value{where}"
                )
                args.extend((json.dumps(sparse), *values))
        if partial:
            where, params = self.where(partial, extra, values)
            statements.append(f"SELECT {columns} FROM packets p WHERE {where}")
            args.extend(params)
        return " UNION ALL ".join(statements) or f"SELECT {columns} FROM packets p WHERE 0", args

    def packet_span(self, cid):
        if cid not in self.spans:
            # Read rowid bounds from a covering index inside this snapshot.
            # A clustered batch can then be scanned in table order. Retain the
            # capture predicate for interleaved data and skip sparse ranges.
            first, last = self.c.execute(
                "SELECT MIN(rowid),MAX(rowid) FROM packets INDEXED BY sqlite_autoindex_packets_1 WHERE capture_id=?",
                (cid,),
            ).fetchone()
            limit = self.captures[cid]["total_packet_count"] * 1.25
            self.spans[cid] = (first, last) if first is not None and last - first + 1 <= limit else None
        return self.spans[cid]

    def filters(self, filters, *, temporary_ips=None):
        """Compile packet filters and, when possible, their whole-tuple counterpart."""
        clauses, args, flow_clauses, flow_args = [], [], [], []
        use_flows = True
        ip, port, protocol, direction, flow_id, side = self.filter_values(filters)
        if ip and side == "remote" and (self.multiple_local_snapshots or temporary_ips):
            address = normalize_ip(ip)
            clauses.append("((source_ip=? AND direction='inbound') OR (destination_ip=? AND direction='outbound'))")
            args.extend((address, address))
            use_flows = False
        elif ip:
            clause, params = ip_condition(ip, side or "any", self.local_ips)
            clauses.append(clause)
            args.extend(params)
            if side in ("source", "destination"):
                use_flows = False
            else:
                flow_clauses.append(clause.replace("source_ip", "a_ip").replace("destination_ip", "b_ip"))
                flow_args.extend(params)
        if port != "":
            try:
                port = int(port)
            except ValueError:
                raise APIError(422, "INVALID_PARAMETER", "端口必须为整数") from None
            if not 0 <= port <= 65535:
                raise APIError(422, "INVALID_PARAMETER", "端口超出范围")
            clauses.append("(source_port=? OR destination_port=?)")
            args.extend((port, port))
            flow_clauses.append("(a_port=? OR b_port=?)")
            flow_args.extend((port, port))
        if protocol:
            clauses.append("(instr(':'||protocols||':',':'||?||':')>0 OR lower(protocol)=?)")
            args.extend((protocol.lower(), protocol.lower()))
            use_flows = False
        if direction:
            if direction not in ("inbound", "outbound", "unknown"):
                raise APIError(422, "INVALID_PARAMETER", "方向无效")
            clauses.append("direction=?")
            args.append(direction)
            use_flows = False
        if flow_id:
            try:
                identifier = int(flow_id)
            except ValueError:
                raise APIError(422, "INVALID_PARAMETER", "会话 ID 无效") from None
            flow = self.c.execute(
                f"SELECT {FLOW_KEY} FROM flows WHERE id=? AND capture_id IN (SELECT id FROM captures WHERE monitor_id=?)",
                (identifier, self.scope.job_id),
            ).fetchone()
            if flow is None:
                raise APIError(404, "FLOW_NOT_FOUND", "该监控任务未找到会话")
            clauses.append(
                "transport_protocol=? AND ((source_ip,source_port,destination_ip,destination_port)=(?,?,?,?) "
                "OR (destination_ip,destination_port,source_ip,source_port)=(?,?,?,?))"
            )
            args.extend((*flow, *tuple(flow)[1:]))
            flow_clauses.append("(protocol,a_ip,a_port,b_ip,b_port)=(?,?,?,?,?)")
            flow_args.extend(flow)
        return clauses, args, flow_clauses if use_flows else None, flow_args

    def totals(self):
        key = self.key("frame_totals")
        if (cached := self.cache.get(key, self.timing)) is not None:
            return cached
        names = ("total_packet_count", "total_byte_count", "analyzed_packet_count", "analyzed_byte_count")
        edge = (0, 0, 0, 0)
        if self.edges:
            where, args = self.where(self.edges)
            with self.timing.measure("scan"):
                edge = self.c.execute(f"""SELECT COUNT(*),COALESCE(SUM(frame_length),0),COUNT(flow_id),
                    COALESCE(SUM(CASE WHEN flow_id IS NOT NULL THEN frame_length ELSE 0 END),0)
                    FROM packets WHERE {where}""", args).fetchone()
        with self.timing.measure("aggregate"):
            result = tuple(value + sum(self.captures[cid][name] for cid in self.whole) for name, value in zip(names, edge))
        return self.cache.put(key, result)

    def flow_table(self, filters, compiled=None):
        clauses, values, flow_clauses, flow_values = compiled or self.filters(filters)
        key = self.key("flow_rows", self.filter_values(filters))
        if (cached := self.cache.get(key, self.timing)) is not None:
            with self.timing.measure("aggregate"):
                self.c.execute(f"CREATE TEMP TABLE window_flows ({FLOW_COLUMNS})")
                self.c.executemany(f"INSERT INTO window_flows VALUES ({','.join('?' for _ in FLOW_FIELDS)})", cached)
            return len(cached)
        sources, args = [], []
        if flow_clauses is not None and self.whole:
            condition, whole_args = captures_in(self.whole)
            sources.append(f"""SELECT id AS flow_id,{FLOW_KEY},start_time,end_time,
                a_to_b_packets,a_to_b_bytes,b_to_a_packets,b_to_a_bytes,direction
                FROM flows WHERE {" AND ".join([condition, *flow_clauses])}""")
            args.extend((*whole_args, *flow_values))
        partial = self.edges if flow_clauses is not None else list(self.captures)
        if partial:
            rows, edge_args = self.packet_sources(partial, [*clauses, "flow_id IS NOT NULL"], values,
                                                  "flow_id,time_seconds,time_nanoseconds,source_ip,source_port,frame_length")
            with self.timing.measure("scan"):
                self.c.execute(f"""CREATE TEMP TABLE edge_flows AS
                    SELECT f.id AS flow_id,f.protocol,f.a_ip,f.a_port,f.b_ip,f.b_port,
                        MIN(p.time_seconds+p.time_nanoseconds/1e9) AS start_time,
                        MAX(p.time_seconds+p.time_nanoseconds/1e9) AS end_time,
                        SUM(p.source_ip=f.a_ip AND p.source_port=f.a_port) AS a_to_b_packets,
                        SUM(CASE WHEN p.source_ip=f.a_ip AND p.source_port=f.a_port THEN p.frame_length ELSE 0 END) AS a_to_b_bytes,
                        SUM(NOT (p.source_ip=f.a_ip AND p.source_port=f.a_port)) AS b_to_a_packets,
                        SUM(CASE WHEN NOT (p.source_ip=f.a_ip AND p.source_port=f.a_port) THEN p.frame_length ELSE 0 END) AS b_to_a_bytes,
                        f.direction
                    FROM ({rows}) p
                    JOIN flows f ON f.id=p.flow_id GROUP BY f.id""", edge_args)
            sources.append("SELECT * FROM edge_flows")
        with self.timing.measure("aggregate"):
            if sources:
                self.c.execute(f"""CREATE TEMP TABLE window_flows AS
                    SELECT MIN(flow_id) AS flow_id,{FLOW_KEY},MIN(start_time) AS start_time,MAX(end_time) AS end_time,
                        SUM(a_to_b_packets) AS a_to_b_packets,SUM(a_to_b_bytes) AS a_to_b_bytes,
                        SUM(b_to_a_packets) AS b_to_a_packets,SUM(b_to_a_bytes) AS b_to_a_bytes,
                        SUM(a_to_b_packets+b_to_a_packets) AS packet_count,SUM(a_to_b_bytes+b_to_a_bytes) AS byte_count,
                        COALESCE(CASE WHEN MIN(NULLIF(direction,'unknown'))=MAX(NULLIF(direction,'unknown'))
                            THEN MIN(NULLIF(direction,'unknown')) END,'unknown') AS direction
                    FROM ({" UNION ALL ".join(sources)}) GROUP BY {FLOW_KEY}""", args)
            else:
                self.c.execute(f"CREATE TEMP TABLE window_flows ({FLOW_COLUMNS})")
        with self.timing.measure("count"):
            count = self.c.execute("SELECT COUNT(*) FROM window_flows").fetchone()[0]
            if count <= FLOW_CACHE_ROWS:
                self.cache.put(key, tuple(tuple(row) for row in self.c.execute("SELECT * FROM window_flows")))
            self.cache.put(self.key("flow_count", self.filter_values(filters)), count)
        return count

    def flow_count(self, light=False):
        key = self.key("flow_count", self.filter_values({}))
        count = self.cache.get(key, self.timing)
        return self.flow_table({}) if count is None and not light else count

    def flow_page(self, filters, ordering, direction, limit, offset):
        if direction and direction not in ("inbound", "outbound", "unknown"):
            raise APIError(422, "INVALID_PARAMETER", "方向无效")
        compiled = self.filters(filters)
        key = self.key("flow_page", self.filter_values(filters), ordering, direction, limit, offset)
        if (page := self.cache.get(key, self.timing)) is not None:
            return page
        total = self.flow_table(filters, compiled)
        where, values = (" WHERE direction=?", [direction]) if direction else ("", [])
        if direction:
            with self.timing.measure("count"):
                total = self.c.execute("SELECT COUNT(*) FROM window_flows" + where, values).fetchone()[0]
        with self.timing.measure("sort"):
            rows = self.c.execute(
                f"SELECT * FROM window_flows{where} ORDER BY {ordering} LIMIT ? OFFSET ?",
                (*values, limit, offset),
            ).fetchall() if offset < total else []
        items = [dict(row, start_time=utc(row["start_time"]), end_time=utc(row["end_time"])) for row in rows]
        return self.cache.put(key, {"items": items, "total": total, "limit": limit, "offset": offset})

    def packet_page(self, filters, ordering, sort, order, limit, offset):
        clauses, values, _, _ = self.filters(filters)
        key = self.key("packet_page", self.filter_values(filters), ordering, limit, offset)
        if (cached := self.cache.get(key, self.timing)) is not None:
            return cached
        all_ids = list(self.captures)
        with self.timing.measure("count"):
            count_key = self.key("packet_counts", self.filter_values(filters))
            counts = self.cache.get(count_key, self.timing)
            if counts is None:
                scan_ids = all_ids if clauses else self.edges
                scan_sql, scan_args = self.packet_sources(scan_ids, clauses, values, "capture_id")
                counts = {row[0]: row[1] for row in self.c.execute(
                    f"SELECT capture_id,COUNT(*) FROM ({scan_sql}) GROUP BY capture_id", scan_args
                )} if scan_ids else {}
                if not clauses:
                    counts.update((cid, self.captures[cid]["total_packet_count"]) for cid in self.whole)
                self.cache.put(count_key, counts)
            total = sum(counts.values())
        rows = []
        if offset < total:
            if sort == "frame_length" and not clauses and offset >= 20_000 and total >= 200_000:
                rows = self.frame_length_keys(counts, order, limit, offset)
            else:
                with self.timing.measure("sort"):
                    chronological = sort in (None, "timestamp")
                    ordered = sorted(counts, key=lambda cid: self.captures[cid]["start_time"]) if chronological else []
                    disjoint = chronological and all(
                        self.captures[a]["end_time"] < self.captures[b]["start_time"] for a, b in zip(ordered, ordered[1:])
                    )
                    if disjoint:
                        rows = self.chronological_keys(ordered, counts, clauses, values, sort == "timestamp" and order == "desc", limit, offset)
                    else:
                        source, args = self.packet_sources(all_ids, clauses, values)
                        rows = self.c.execute(
                            f"SELECT capture_id,packet_id FROM ({source}) ORDER BY {ordering} LIMIT ? OFFSET ?",
                            (*args, limit, offset),
                        ).fetchall()
        with self.timing.measure("scan"):
            items = []
            for capture_id, packet_id in rows:
                row = self.c.execute("SELECT * FROM packets WHERE capture_id=? AND packet_id=?", (capture_id, packet_id)).fetchone()
                items.append(packet_summary(row, self.captures[capture_id]))
        return self.cache.put(key, {"items": items, "total": total, "limit": limit, "offset": offset})

    def frame_length_keys(self, counts, order, limit, offset):
        ready = set()
        with self.timing.measure("aggregate"):
            self.c.execute("""CREATE TEMP TABLE packet_lengths (
                length INTEGER,capture_id TEXT,total INTEGER,PRIMARY KEY(length,capture_id)
            ) WITHOUT ROWID""")
            if self.whole:
                where, args = captures_in(self.whole)
                stored = self.c.execute(
                    f"""SELECT capture_id,json_extract(summary_json,'$.frame_lengths')
                        FROM capture_insights WHERE {where} AND json_type(summary_json,'$.frame_lengths')='array'""",
                    args,
                )
                for cid, payload in stored:
                    histogram = json.loads(payload)
                    if sum(count for _, count in histogram) == counts[cid]:
                        self.c.executemany("INSERT INTO packet_lengths VALUES (?,?,?)", ((length, cid, count) for length, count in histogram))
                        ready.add(cid)
        with self.timing.measure("scan"):
            for cid in counts:
                if cid in ready:
                    continue
                partial = cid in self.edges
                bounds, args = (self.bounds, self.bound_args) if partial else ([], [])
                index = "packets_capture_time" if partial else "sqlite_autoindex_packets_1"
                source = "packets INDEXED BY " + index
                if self.compact:
                    source = "packets"
                elif not partial and (span := self.packet_span(cid)):
                    source = "packets NOT INDEXED"
                    bounds, args = ("rowid BETWEEN ? AND ?",), span
                where = " AND ".join(("capture_id=?", *bounds))
                self.c.execute(
                    f"""INSERT INTO packet_lengths SELECT frame_length,?,COUNT(*) FROM {source}
                        WHERE {where} GROUP BY frame_length""", (cid, cid, *args),
                )
        # Rank by length first, then skip whole runs of equal-length packets
        # using the same capture ID and packet ID tie breakers as the list.
        rows = []
        with self.timing.measure("sort"):
            lengths = self.c.execute(
                f"SELECT length,SUM(total) FROM packet_lengths GROUP BY length ORDER BY length {order.upper()}"
            )
            for length, total in lengths:
                if offset >= total:
                    offset -= total
                    continue
                for cid, count in self.c.execute("SELECT capture_id,total FROM packet_lengths WHERE length=? ORDER BY capture_id", (length,)):
                    if offset >= count:
                        offset -= count
                        continue
                    bounds, args = (self.bounds, self.bound_args) if cid in self.edges else ([], [])
                    where = " AND ".join(("capture_id=?", "frame_length=?", *bounds))
                    rows.extend(self.c.execute(
                        f"SELECT capture_id,packet_id FROM packets WHERE {where} ORDER BY packet_id LIMIT ? OFFSET ?",
                        (cid, length, *args, limit - len(rows), offset),
                    ).fetchall())
                    offset = 0
                    if len(rows) == limit:
                        return rows
        return rows

    def chronological_keys(self, ordered, counts, clauses, values, reverse, limit, offset):
        rows = []
        order = "DESC" if reverse else "ASC"
        for cid in reversed(ordered) if reverse else ordered:
            if offset >= counts[cid]:
                offset -= counts[cid]
                continue
            bounds, bound_args = (self.bounds, self.bound_args) if cid in self.edges else ([], [])
            where = " AND ".join(("capture_id=?", *bounds, *clauses))
            rows.extend(self.c.execute(
                f"SELECT capture_id,packet_id FROM packets WHERE {where} "
                f"ORDER BY time_seconds {order},time_nanoseconds {order},packet_id LIMIT ? OFFSET ?",
                (cid, *bound_args, *values, limit - len(rows), offset),
            ).fetchall())
            if len(rows) == limit:
                break
            offset = 0
        return rows

    def insight_rollups(self, filters, compiled, temporary_ips):
        attribution_ips = temporary_ips or self.local_ips
        clauses, values, _, _ = compiled
        protocol = filters.get("protocol", "").lower() if len(clauses) == 1 and filters.get("protocol") else ""
        key = self.key("insights", self.filter_values(filters), tuple(temporary_ips))
        if (cached := self.cache.get(key, self.timing)) is not None:
            return cached
        use_rollups = not temporary_ips and (not clauses or bool(protocol))
        scan = list(self.edges) if use_rollups else list(self.captures)

        parts = []
        if use_rollups and self.whole:
            with self.timing.measure("aggregate"):
                parts.append(merge_insights(self.insight_blocks(attribution_ips, scan, protocol), attribution_ips))
        if scan:
            with self.timing.measure("scan"):
                parts.append(merge_insights(self.packet_insight_groups(scan, clauses, values, temporary_ips), attribution_ips))
        with self.timing.measure("aggregate"):
            result = parts[0] if len(parts) == 1 else merge_insights(parts, attribution_ips)
        return self.cache.put(key, result)

    def insight_blocks(self, attribution_ips, scan, protocol):
        blocks = defaultdict(list)
        for cid in self.whole:
            stamp = self.captures[cid]["start_time"] or self.captures[cid]["completed_at"] or 0
            blocks[math.floor(stamp / 21600)].append(cid)
        for block, ids in sorted(blocks.items()):
            # A rolling query reuses interior blocks as segments enter or leave
            # its edges. Retention and publication revise only affected blocks.
            revision = self.revision(tuple(tuple(self.captures[cid]) for cid in sorted(ids)))
            key = (self.scope.job_id, "insight_block", block, revision, tuple(attribution_ips), protocol)
            cached = self.cache.get(key, self.timing)
            if cached is None:
                condition, args = captures_in(ids)
                found = set()

                def matching_rollups():
                    for row in self.c.execute(f"SELECT capture_id,summary_json FROM capture_insights WHERE {condition}", args):
                        summary = json.loads(row["summary_json"])
                        snapshot = self.captures[row["capture_id"]]["local_ips"]
                        if snapshot is not None and set(summary["local_ips"]) == set(json.loads(snapshot)):
                            if protocol:
                                matches = [
                                    f":{protocol}:" in f":{item['protocols']}:" or item["protocol"].lower() == protocol
                                    for item in summary["protocol_stacks"]
                                ]
                                if any(matches) and not all(matches):
                                    continue
                                if not any(matches):
                                    found.add(row["capture_id"])
                                    continue
                            found.add(row["capture_id"])
                            yield summary

                summary = merge_insights(matching_rollups(), attribution_ips)
                cached = self.cache.put(key, (summary, tuple(cid for cid in ids if cid not in found)))
            summary, missing = cached
            scan.extend(missing)
            yield summary

    def packet_insight_groups(self, ids, clauses, values, temporary_ips):
        for offset in range(0, len(ids), 64):
            batch = ids[offset:offset + 64]
            if temporary_ips:
                source, args = self.packet_sources(batch)
                source, args = temporary_packet_source(source, args, temporary_ips)
                if clauses:
                    source = f"SELECT * FROM ({source}) WHERE {' AND '.join(clauses)}"
                    args.extend(values)
            else:
                source, args = self.packet_sources(batch, clauses, values, INSIGHT_COLUMNS + ",direction")
            groups = self.c.execute(f"""
                SELECT protocols,protocol,CASE remote WHEN 1 THEN destination_ip WHEN 2 THEN source_ip END AS host,
                    CASE WHEN source_port IS NOT NULL AND destination_port IS NOT NULL THEN
                        transport_protocol || '/' || CASE remote WHEN 1 THEN destination_port WHEN 2 THEN source_port END END AS port,
                    COUNT(*) AS packet_count,SUM(frame_length) AS byte_count
                FROM (SELECT *,CASE direction WHEN 'outbound' THEN 1 WHEN 'inbound' THEN 2 END AS remote
                      FROM ({source}))
                GROUP BY protocols,protocol,host,port
            """, args)
            totals = {"total_packet_count": 0, "total_byte_count": 0, "remote_packet_count": 0, "unassigned_packet_count": 0,
                      "protocol_stacks": [], "remote_hosts": [], "remote_ports": []}
            for row in groups:
                count, size = row["packet_count"], row["byte_count"]
                counts = {"packet_count": count, "byte_count": size}
                totals["total_packet_count"] += count
                totals["total_byte_count"] += size
                totals["protocol_stacks"].append(dict(counts, protocols=row["protocols"], protocol=row["protocol"]))
                if row["host"] is None:
                    totals["unassigned_packet_count"] += count
                else:
                    totals["remote_packet_count"] += count
                    totals["remote_hosts"].append(dict(counts, name=row["host"]))
                    if row["port"] is not None:
                        totals["remote_ports"].append(dict(counts, name=row["port"]))
            yield totals


def merge_insights(parts, local_ips):
    result = {"local_ips": local_ips, "byte_basis": "frame.len"}
    totals = ("total_packet_count", "total_byte_count", "remote_packet_count", "unassigned_packet_count")
    result.update(dict.fromkeys(totals, 0))
    dimensions_by_field = {"protocol_stacks": ("protocols", "protocol"), "remote_hosts": ("name",), "remote_ports": ("name",)}
    by_field = {field: defaultdict(lambda: [0, 0]) for field in dimensions_by_field}
    for part in parts:
        result["population"] = "all_captured_frames"
        for field in totals:
            result[field] += part[field]
        for field, dimensions in dimensions_by_field.items():
            for row in part[field]:
                counts = by_field[field][tuple(row[name] for name in dimensions)]
                counts[0] += row["packet_count"]
                counts[1] += row["byte_count"]
    for field, dimensions in dimensions_by_field.items():
        rows = by_field[field].items()
        if field == "protocol_stacks":
            rows = sorted(rows, key=lambda item: item[0])
        result[field] = [dict(zip(dimensions, names), packet_count=packets, byte_count=size)
                         for names, (packets, size) in rows]
    result["remote_byte_count"] = sum(row["byte_count"] for row in result["remote_hosts"])
    return result
