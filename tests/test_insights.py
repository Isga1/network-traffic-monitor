from conftest import frame, import_file, write_pcap
from backend.packets.insights import classify_stack, exclusive_distribution


def test_baseline_stacks_and_remote_endpoints_reconcile(client, baseline):
    job = import_file(client, baseline)
    root = f"/api/v1/captures/{job['capture_id']}"
    data = client.get(root + '/insights').json()
    assert data['total_packet_count'] == sum(r['packet_count'] for r in data['protocol_stacks']) == 1379
    assert data['total_byte_count'] == sum(r['byte_count'] for r in data['protocol_stacks']) == 597372
    assert sum(r['packet_count'] for r in data['distribution']) == 1379
    assert sum(r['byte_count'] for r in data['distribution']) == 597372
    assert {row['name'] for row in data['distribution']} >= {'UNKNOWN', 'OTHER', 'TLS', 'TCP'}
    assert data['remote_packet_count'] == 1379 and data['unassigned_packet_count'] == 0
    assert len(data['remote_hosts']) == 10
    assert all(r['name'] != '172.18.19.4' for r in data['remote_hosts'])
    assert data['remote_ports'][0] == {'name': 'TCP/443', 'packet_count': 1108, 'byte_count': 527608}
    assert sum(r['packet_count'] for r in data['remote_ports']) + data['remote_ports_remainder']['packet_count'] == 1379
    assert sum(r['byte_count'] for r in data['remote_hosts']) + data['remote_hosts_remainder']['byte_count'] == 597372
    assert data['hierarchy_nonexclusive'] and sum(r['packet_count'] for r in data['hierarchy']) > 1379
    assert client.delete(root + '/raw').status_code == 200
    assert client.get(root + '/insights').json() == data
    response = client.get(root + '/insights?protocol=TCP')
    assert response.status_code == 410 and response.json()['error']['code'] == 'INSIGHTS_FILTER_UNAVAILABLE'


def test_all_frames_original_lengths_unknown_endpoints_and_no_local_ip(client, tmp_path):
    local='10.0.0.1'
    packets=[(1.1, frame(source=local,destination='10.0.0.2',destination_port=443), 200),
             (2.1, frame(source='10.0.0.3',destination=local,source_port=53,destination_port=50000,protocol='UDP'), None),
             (3.1, frame(source='10.0.0.3',destination='10.0.0.4'), None)]
    path=write_pcap(tmp_path/'mixed.pcap',packets)
    job=import_file(client,path,local_ips=(local,))
    root=f"/api/v1/captures/{job['capture_id']}"
    data=client.get(root+'/insights?metric=packets&top_n=1').json()
    assert data['total_packet_count']==3 and data['total_byte_count']==200+len(packets[1][1])+len(packets[2][1])
    assert data['remote_packet_count']==2 and data['unassigned_packet_count']==1
    assert len(data['remote_hosts'])==1 and len(data['remote_ports'])==1
    filtered=client.get(root+'/insights?protocol=TCP&direction=outbound&port=443').json()
    assert filtered['total_packet_count']==1 and filtered['total_byte_count']==200
    assert filtered['capture_total_packet_count']==3
    assert filtered['remote_hosts'][0]['name']=='10.0.0.2'
    assert client.get(root+'/insights?ip=10.0.0.99').json()['total_packet_count']==0
    empty_local=import_file(client,path,local_ips=())
    without=client.get(f"/api/v1/captures/{empty_local['capture_id']}/insights").json()
    assert without['remote_hosts']==without['remote_ports']==[] and without['unassigned_packet_count']==3


def test_insights_time_filter_validation_and_full_deletion(client, tmp_path):
    job=import_file(client,write_pcap(tmp_path/'time.pcap',[(1.1,frame(),None),(2.1,frame(),None)]))
    root=f"/api/v1/captures/{job['capture_id']}"
    assert client.get(root+'/insights?start=1970-01-01T00:00:01Z&end=1970-01-01T00:00:02Z').json()['total_packet_count']==1
    for query in ('top_n=0','top_n=51','metric=other','ip=bad','port=65536','start=bad','start=1970-01-01T00:00:02Z&end=1970-01-01T00:00:01Z'):
        assert client.get(root+'/insights?'+query).status_code==422,query
    assert client.delete(root).status_code==200
    with client.app.state.database.connect() as db:
        assert db.execute('SELECT COUNT(*) FROM capture_insights').fetchone()[0]==0


def test_temporary_local_addresses_recompute_only_the_current_insights_query(client, tmp_path):
    records = [
        (1.0, frame(), 130),
        (2.0, frame("2001:db8::2", "2001:db8::1", 53, 50000, "UDP"), 100),
        (3.0, frame("10.0.0.3", "10.0.0.4"), 120),
        (4.0, frame("10.0.0.1", "10.0.0.1"), 95),
        (5.0, bytes.fromhex("00112233445566778899aabb0806") + bytes(28), None),
    ]
    capture = import_file(client, write_pcap(tmp_path / "directions.pcap", records), local_ips=())
    root = f"/api/v1/captures/{capture['capture_id']}"
    original = client.get(root + "/insights").raise_for_status().json()
    assert original["unassigned_packet_count"] == 5
    params = {"temporary_local_ips": "10.0.0.1,2001:0db8::1"}
    data = client.get(root + "/insights", params=params).raise_for_status().json()
    assert data["temporary_local_ips"] == data["local_ips"] == ["10.0.0.1", "2001:db8::1"]
    assert data["distribution"] == original["distribution"]
    assert data["unassigned_packet_count"] == 3
    assert [host["name"] for host in data["remote_hosts"]] == ["10.0.0.2", "2001:db8::2"]
    assert [port["name"] for port in data["remote_ports"]] == ["TCP/443", "UDP/53"]
    inbound = client.get(root + "/insights", params={**params, "direction": "inbound"}).raise_for_status().json()
    assert inbound["total_packet_count"] == 1 and inbound["remote_ports"][0]["name"] == "UDP/53"
    assert client.get(root + "/insights").json() == original
    assert client.get(root + "/packets?direction=unknown").json()["total"] == 5
    for invalid in ("", "bad", "10.0.0.1,", ",".join(["::1"] * 65)):
        assert client.get(root + "/insights", params={"temporary_local_ips": invalid}).status_code == 422
    client.delete(root + "/raw").raise_for_status()
    assert client.get(root + "/insights", params=params).status_code == 410
    assert client.get(root + "/insights").json() == original


def test_historical_index_backfill_and_missing_data_do_not_invent_distributions(client, baseline):
    job=import_file(client,baseline)
    root=f"/api/v1/captures/{job['capture_id']}"
    with client.app.state.database.connect() as db:
        db.execute('DELETE FROM capture_insights')
    assert client.get(root+'/insights').json()['total_packet_count']==1379
    assert client.delete(root+'/raw').status_code==200
    with client.app.state.database.connect() as db:
        db.execute('DELETE FROM capture_insights')
    assert client.get(root+'/insights').status_code==410
    assert client.get(root+'/flows').json()['total']==36


def test_classification_priority_is_exclusive_and_never_guessed_from_ports():
    for stack, category in [('eth:ip:udp:quic:tls:http3','HTTP'), ('eth:ipv6:udp:quic:tls','QUIC'),
                            ('eth:ip:udp:dns','DNS'), ('eth:ip:tcp:tls','TLS'), ('eth:ip:tcp','TCP'),
                            ('eth:ip:udp','UDP'), ('eth:ipv6:icmpv6','ICMP'), ('eth:arp','ARP'),
                            ('eth:ip:gre','OTHER'), ('eth:ethertype:data','UNKNOWN'), ('','UNKNOWN')]:
        assert classify_stack(stack)==category
    rows=exclusive_distribution([{'protocols':'ip:tcp:tls','packet_count':3,'byte_count':300},
                                 {'protocols':'ip:tcp','packet_count':2,'byte_count':200}])
    assert sum(r['packet_count'] for r in rows)==5
    assert next(r for r in rows if r['name']=='TCP')['packet_count']==2
