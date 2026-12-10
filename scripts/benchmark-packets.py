"""Reproduce TShark startup/query costs without modifying the application DB."""
import argparse
import json
import statistics
import struct
import sys
import tempfile
import time
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from backend.config import find_tshark
from backend.core.dissection import PacketDissector

parser = argparse.ArgumentParser()
parser.add_argument('--packets', type=int, default=100000)
parser.add_argument('--repeats', type=int, default=3)
parser.add_argument('--output', type=Path, default=ROOT / 'artifacts/p20-packet-benchmark.json')
args = parser.parse_args()
if not 1 <= args.packets <= 1000000 or not 1 <= args.repeats <= 20:
    parser.error('packets must be 1..1000000 and repeats 1..20')
# A valid Ethernet + IPv4 + TCP SYN frame, deterministic and payload-free.
frame = bytes.fromhex('00112233445566778899aabb08004500002800010000400600000a0000010a000002c35001bb00000001000000005002200000000000')
with tempfile.TemporaryDirectory(prefix='monitor-benchmark-') as directory:
    path = Path(directory) / 'benchmark.pcap'
    with path.open('wb') as output:
        output.write(struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        for index in range(args.packets):
            output.write(struct.pack('<IIII', 1700000000 + index // 1000, index % 1000 * 1000, len(frame), len(frame)) + frame)
    dissector = PacketDissector(find_tshark(), 60)
    cases=[]
    for packet_id in (1, args.packets):
        durations=[]
        with patch('backend.core.dissection.subprocess.run', wraps=__import__('subprocess').run) as launches:
            for _ in range(args.repeats):
                start=time.perf_counter()
                tree=dissector.protocol_tree(path, packet_id)
                raw=dissector.raw_bytes(path, packet_id, len(frame))
                assert tree and raw==frame
                durations.append(round((time.perf_counter()-start)*1000, 2))
            cases.append({'packet_id':packet_id,'median_ms':statistics.median(durations),'samples_ms':durations,'tshark_launches':launches.call_count})
    result={'packets':args.packets,'file_bytes':path.stat().st_size,'repeats':args.repeats,'query':'protocol_tree_and_real_bytes','cases':cases,'optimization_in_p20':False,'note':'Measurements only; bounded caching and segment indexing remain P2.2 work.'}
args.output.parent.mkdir(parents=True,exist_ok=True)
args.output.write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8')
print(json.dumps(result))
