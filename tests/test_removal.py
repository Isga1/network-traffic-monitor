import time
from pathlib import Path
from uuid import uuid4

from fastapi.testclient import TestClient

from backend.main import create_app
from conftest import frame, import_file, write_pcap


def seed(client, tmp_path):
    client.post('/api/v1/alert-rules', json={'name': 'remove-test', 'metric': 'packets_per_second', 'threshold': 1})
    job = import_file(client, write_pcap(tmp_path / 'remove.pcap', [(1.1, frame(), None), (1.2, frame(), None)]))
    return job['capture_id']


def test_raw_cleanup_preserves_summary_alerts_and_full_delete_cascades(client, tmp_path):
    capture_id = seed(client, tmp_path)
    root = '/api/v1/captures/' + capture_id
    before = client.get(root).json()
    assert before['alert_count'] == 1
    for _ in range(2):
        assert client.delete(root + '/raw').json()['status'] == 'completed'
    after = client.get(root).json()
    assert not after['raw_available'] and after['alert_count'] == before['alert_count']
    assert client.get(root + '/flows').json()['total'] == 1
    assert client.get(root + '/alerts').json()['total'] == 1
    assert client.get(root + '/packets').status_code == 410
    for _ in range(2):
        assert client.delete(root).json()['status'] == 'completed'
    assert client.get(root).status_code == 404
    assert client.get('/api/v1/captures').json()['total'] == 0
    with client.app.state.database.connect() as db:
        for table in ('captures', 'packets', 'flows', 'traffic_buckets', 'alerts'):
            assert db.execute('SELECT COUNT(*) FROM ' + table).fetchone()[0] == 0
    assert not list((client.app.state.settings.data_dir / 'captures').iterdir())


def test_delete_rejects_readers_and_active_processing(client, tmp_path):
    capture_id = seed(client, tmp_path)
    root = '/api/v1/captures/' + capture_id
    database = client.app.state.database
    with database.file_lease(capture_id):
        for suffix in ('', '/raw'):
            response = client.delete(root + suffix)
            assert response.status_code == 409 and response.json()['error']['code'] == 'CAPTURE_IN_USE'
    for status in ('queued', 'analyzing'):
        with database.connect() as db:
            db.execute('UPDATE captures SET status=? WHERE id=?', (status, capture_id))
        assert client.delete(root).status_code == 409
    with database.connect() as db:
        db.execute("UPDATE captures SET status='completed',packet_index_status='indexing' WHERE id=?", (capture_id,))
    assert client.delete(root).status_code == 409
    with database.connect() as db:
        db.execute("UPDATE captures SET packet_index_status='ready' WHERE id=?", (capture_id,))
    assert client.delete(root).status_code == 200


def test_file_failure_does_not_report_success_and_recovers_after_restart(settings, tmp_path, monkeypatch):
    with TestClient(create_app(settings)) as client:
        capture_id = seed(client, tmp_path)
        root = '/api/v1/captures/' + capture_id
        original = Path.unlink
        def locked(path, *args, **kwargs):
            if path.parent == settings.data_dir / 'captures':
                raise PermissionError('locked for test')
            return original(path, *args, **kwargs)
        with monkeypatch.context() as patch:
            patch.setattr(Path, 'unlink', locked)
            response = client.delete(root)
            assert response.status_code == 503
            assert response.json()['error']['code'] == 'CAPTURE_REMOVAL_PENDING'
            assert client.get(root).status_code == 409
            listed = client.get('/api/v1/captures').json()['items'][0]
            assert listed['removal_pending'] and listed['removal_mode'] == 'batch' and not listed['raw_available']
            with client.app.state.database.connect() as db:
                assert db.execute('SELECT COUNT(*) FROM packets').fetchone()[0] == 2
                assert db.execute('SELECT state FROM capture_removals').fetchone()[0] == 'pending'
    with TestClient(create_app(settings)) as restarted:
        assert restarted.get(root).status_code == 404
        assert restarted.delete(root).json()['already_completed']
        with restarted.app.state.database.connect() as db:
            assert db.execute('SELECT COUNT(*) FROM packets').fetchone()[0] == 0
            assert db.execute('SELECT COUNT(*) FROM alerts').fetchone()[0] == 0
        assert not list((settings.data_dir / 'captures').iterdir())


def test_missing_file_and_job_history_are_recoverable(client, tmp_path):
    capture_id = seed(client, tmp_path)
    database = client.app.state.database
    with database.connect() as db:
        raw = db.execute('SELECT raw_path FROM captures WHERE id=?', (capture_id,)).fetchone()[0]
        job_id, request_id = str(uuid4()), str(uuid4())
        db.execute("INSERT INTO capture_jobs (id,request_id,parameters,interface,profile,duration_seconds,max_bytes,local_ips,source_label,created_at,status,capture_id) "
                   "VALUES (?,?,'{}','test','all',1,1048576,'[]','',?,'completed',?)", (job_id, request_id, time.time(), capture_id))
    (client.app.state.settings.data_dir / raw).unlink()
    assert client.delete('/api/v1/captures/' + capture_id).status_code == 200
    with database.connect() as db:
        job = db.execute('SELECT * FROM capture_jobs').fetchone()
        assert job['result_deleted'] and job['capture_id'] is None and job['request_id'] == request_id
    assert client.delete('/api/v1/captures/' + str(uuid4())).status_code == 404


def test_database_failure_after_unlink_is_retried_without_false_success(client, tmp_path):
    capture_id = seed(client, tmp_path)
    root = '/api/v1/captures/' + capture_id
    database = client.app.state.database
    with database.connect() as db:
        raw = db.execute('SELECT raw_path FROM captures WHERE id=?', (capture_id,)).fetchone()[0]
        db.execute("CREATE TRIGGER block_removal BEFORE DELETE ON captures BEGIN SELECT RAISE(FAIL,'test database failure'); END")
    response = client.delete(root)
    assert response.status_code == 503
    assert not (client.app.state.settings.data_dir / raw).exists()
    assert client.get(root).status_code == 409
    with database.connect() as db:
        assert db.execute('SELECT COUNT(*) FROM packets').fetchone()[0] == 2
        assert db.execute('SELECT state FROM capture_removals').fetchone()[0] == 'pending'
        db.execute('DROP TRIGGER block_removal')
    assert client.delete(root).json()['status'] == 'completed'
    assert client.get(root).status_code == 404
    with database.connect() as db:
        assert db.execute('SELECT COUNT(*) FROM packets').fetchone()[0] == 0
