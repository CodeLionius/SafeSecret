import os
import pytest
from app import app, secrets_store, storage, limiter
import time
import io
import threading
import re
from concurrent.futures import ThreadPoolExecutor


@pytest.fixture
def client():
    app.config['TESTING'] = True
    app.config['RATELIMIT_ENABLED'] = False
    limiter.enabled = False  # Explicitly disable Flask-Limiter
    with app.test_client() as client:
        yield client


# Helper to clear secrets_store between tests
def clear_store():
    secrets_store.clear()


def csrf_post(client, path, data, **kwargs):
    csrf_page = '/' if path == '/upload' else path
    page = client.get(csrf_page)
    token = re.search(rb'name="csrf_token" value="([^"]+)"', page.data).group(1).decode()
    return client.post(path, data={**data, 'csrf_token': token}, **kwargs)


# Test secret creation and retrieval
def test_secret_lifecycle(client):
    clear_store()
    # Create secret
    resp = csrf_post(client, '/', {
        'message': 'my secret',
        'pin': '12345',
        'exp': '1',
        'exp_unit': 'minutes'
    }, follow_redirects=True)
    # Should redirect to /created page
    assert b'Secret Link Generated' in resp.data or b'File Upload Complete' in resp.data
    # Extract key from the store
    for k in secrets_store:
        key = k
        break
    # Access secret page (GET)
    resp = client.get(f'/combo/{key}')
    assert b'Enter PIN' in resp.data or b'PIN is required' in resp.data
    # Submit correct PIN
    resp = csrf_post(client, f'/combo/{key}', {'pin': '12345'})
    assert b'my secret' in resp.data
    # Secret should be destroyed after read
    assert key not in secrets_store


def test_concurrent_secret_reads_only_reveal_once(client):
    clear_store()
    csrf_post(client, '/', {
        'message': 'one-time secret',
        'pin': '12345',
        'exp': '1',
        'exp_unit': 'minutes'
    })
    key = next(iter(secrets_store))
    start = threading.Barrier(2)

    def read_secret():
        with app.test_client() as concurrent_client:
            page = concurrent_client.get(f'/combo/{key}')
            token = re.search(rb'name="csrf_token" value="([^"]+)"', page.data).group(1).decode()
            start.wait(timeout=5)
            return concurrent_client.post(
                f'/combo/{key}', data={'pin': '12345', 'csrf_token': token}
            ).data

    with ThreadPoolExecutor(max_workers=2) as executor:
        responses = list(executor.map(lambda _: read_secret(), range(2)))

    assert sum(b'one-time secret' in response for response in responses) == 1
    assert key not in secrets_store
    assert storage.load(key) is None


def test_created_page_does_not_print_secret_link(client, capsys):
    clear_store()
    csrf_post(client, '/', {
        'message': 'private',
        'pin': '12345',
        'exp': '1',
        'exp_unit': 'minutes'
    })
    key = next(iter(secrets_store))

    client.get(f'/created?key={key}')

    assert key not in capsys.readouterr().out


# Test wrong PIN and attempts
def test_wrong_pin_attempts(client):
    clear_store()
    csrf_post(client, '/', {
        'message': 'test',
        'pin': 'abcde',
        'exp': '1',
        'exp_unit': 'minutes'
    })
    key = next(iter(secrets_store))
    # 2 wrong attempts
    for _ in range(2):
        resp = csrf_post(client, f'/combo/{key}', {'pin': 'wrong1'})
        assert b'Incorrect PIN' in resp.data
    # 3rd wrong attempt destroys secret
    resp = csrf_post(client, f'/combo/{key}', {'pin': 'wrong2'})
    assert b'Too many incorrect attempts' in resp.data
    assert key not in secrets_store


# Test expiration
def test_expiration(client):
    clear_store()
    csrf_post(client, '/', {
        'message': 'expire',
        'pin': '54321',
        'exp': '1',
        'exp_unit': 'minutes'
    })
    key = next(iter(secrets_store))
    # Simulate time passing
    secrets_store[key]['expire_at'] = int(time.time()) - 1
    resp = client.get(f'/combo/{key}')
    assert b'Secret not found or expired' in resp.data or b'expired' in resp.data
    assert key not in secrets_store


# Test PIN length validation
def test_pin_length(client):
    clear_store()
    resp = csrf_post(client, '/', {
        'message': 'short pin',
        'pin': '123',
        'exp': '1',
        'exp_unit': 'minutes'
    })
    assert b'PIN must be 5 alphanumeric characters' in resp.data


# Test missing fields
def test_missing_fields(client):
    clear_store()
    resp = csrf_post(client, '/', {
        'message': '',
        'pin': '',
        'exp': '',
        'exp_unit': 'minutes'
    })
    assert b'All fields are required' in resp.data


def test_file_upload_download(client):
    # Simulate chunked upload of a small file
    pin = '54321'
    exp = '1'
    exp_unit = 'minutes'
    filename = 'test.txt'
    content = b'hello file secret'
    key = None
    chunk_size = 5  # bytes, for test
    total_chunks = (len(content) + chunk_size - 1) // chunk_size
    # Start upload
    for idx in range(total_chunks):
        chunk = content[idx*chunk_size:(idx+1)*chunk_size]
        form = {
            'filename': filename,
            'chunk_idx': str(idx),
            'total_chunks': str(total_chunks),
            'file_size': str(len(content)),
            'pin': pin,
            'exp': exp,
            'exp_unit': exp_unit
        }
        data = {'chunk': (io.BytesIO(chunk), filename)}
        resp = csrf_post(client, '/upload', {**form, **data}, content_type='multipart/form-data')
        assert resp.status_code == 200
        key = resp.get_json()['key']
    # Now check /created page which should have the filename
    resp = client.get(f'/created?key={key}')
    assert b'test.txt' in resp.data or b'files.zip' in resp.data
    # Try to download with wrong PIN
    resp = csrf_post(client, f'/download/{key}/{filename}', {'pin': 'wrongpin'})
    assert b'Incorrect PIN' in resp.data
    # Download with correct PIN
    resp = csrf_post(client, f'/download/{key}/{filename}', {'pin': pin})
    assert resp.status_code == 200
    token_url = re.search(rb'href="([^"]*/download/[^"]+)"', resp.data).group(1).decode()
    resp = client.get(token_url)
    assert b'hello file secret' in resp.data
    assert resp.headers['Content-Disposition'].startswith('attachment;')
    assert client.get(token_url).status_code == 404
    # After download, file should be destroyed
    resp = client.get(f'/download/{key}/{filename}')
    assert b'File not found or expired' in resp.data


def test_text_only_secret(client):
    clear_store()
    resp = csrf_post(client, '/', {
        'message': 'just text',
        'pin': '12345',
        'exp': '1',
        'exp_unit': 'minutes'
    })
    key = next(iter(secrets_store))
    resp = client.get(f'/created?key={key}')
    assert b'Secret Link Generated' in resp.data
    assert b'Share this Link' in resp.data or b'Share this link' in resp.data
    assert b'/combo/' in resp.data  # the share link should be present


def test_file_only_secret(client):
    clear_store()
    pin = '54321'
    exp = '1'
    exp_unit = 'minutes'
    filename = 'file.txt'
    content = b'file content'
    chunk_size = 5
    total_chunks = (len(content) + chunk_size - 1) // chunk_size
    key = None
    for idx in range(total_chunks):
        chunk = content[idx*chunk_size:(idx+1)*chunk_size]
        form = {
            'filename': filename,
            'chunk_idx': str(idx),
            'total_chunks': str(total_chunks),
            'file_size': str(len(content)),
            'pin': pin,
            'exp': exp,
            'exp_unit': exp_unit
        }
        data = {'chunk': (io.BytesIO(chunk), filename)}
        resp = csrf_post(client, '/upload', {**form, **data}, content_type='multipart/form-data')
        assert resp.status_code == 200
        key = resp.get_json()['key']
    resp = client.get(f'/created?key={key}')
    assert b'file.txt' in resp.data
    assert b'Share this Link' in resp.data
    assert b'input type="text"' in resp.data 


def test_text_and_file_secret(client):
    clear_store()
    # First, create a text+file secret via the main form
    data = {
        'message': 'combo secret',
        'pin': '99999',
        'exp': '1',
        'exp_unit': 'minutes'
    }
    # Simulate file upload
    file_data = {'files': (io.BytesIO(b'combo file'), 'combo.txt')}
    resp = csrf_post(client, '/', {**data, **file_data}, content_type='multipart/form-data')
    key = next(iter(secrets_store))
    resp = client.get(f'/created?key={key}')
    assert b'combo.txt' in resp.data
    assert b'Share this Link' in resp.data

def test_chunked_upload_with_message(client):
    clear_store()
    pin = '88888'
    exp = '1'
    exp_unit = 'minutes'
    filename = 'withmsg.txt'
    content = b'file with secret text'
    secret_text = 'this is the secret text!'
    chunk_size = 5
    total_chunks = (len(content) + chunk_size - 1) // chunk_size
    key = None
    for idx in range(total_chunks):
        chunk = content[idx*chunk_size:(idx+1)*chunk_size]
        form = {
            'filename': filename,
            'chunk_idx': str(idx),
            'total_chunks': str(total_chunks),
            'file_size': str(len(content)),
            'pin': pin,
            'exp': exp,
            'exp_unit': exp_unit,
            'message': secret_text if idx == 0 else ''  # Only send message on first chunk
        }
        data = {'chunk': (io.BytesIO(chunk), filename)}
        resp = csrf_post(client, '/upload', {**form, **data}, content_type='multipart/form-data')
        assert resp.status_code == 200
        key = resp.get_json()['key']
    # Download with correct PIN, should show both file and secret text
    resp = csrf_post(client, f'/download/{key}/{filename}', {'pin': pin})
    assert b'file with secret text' not in resp.data  # file content is not shown directly
    assert b'this is the secret text!' in resp.data  # secret text should be shown
    assert b'withmsg.txt' in resp.data  # file name should be shown


def test_csrf_is_required(client):
    assert client.post('/', data={
        'message': 'csrf test',
        'pin': '12345',
        'exp': '1',
    }).status_code == 400


def test_direct_file_storage_is_encrypted(client):
    clear_store()
    plaintext = b'confidential upload'
    csrf_post(client, '/', {
        'message': '',
        'pin': '12345',
        'exp': '1',
        'exp_unit': 'minutes',
        'files': (io.BytesIO(plaintext), 'private.txt'),
    }, content_type='multipart/form-data')
    entry = next(iter(secrets_store.values()))
    stored_chunks = entry['files']['private.txt']['chunks']
    assert plaintext not in b''.join(stored_chunks)


def test_upload_rejects_out_of_range_chunk(client):
    response = csrf_post(client, '/upload', {
        'filename': 'file.txt',
        'chunk_idx': '1',
        'total_chunks': '1',
        'file_size': '1',
        'pin': '12345',
        'exp': '1',
        'exp_unit': 'minutes',
        'chunk': (io.BytesIO(b'x'), 'file.txt'),
    }, content_type='multipart/form-data')
    assert response.status_code == 400


def test_share_link_uses_configured_public_origin(client, monkeypatch):
    clear_store()
    monkeypatch.setitem(app.config, 'PUBLIC_BASE_URL', 'https://safe.example')
    csrf_post(client, '/', {
        'message': 'share safely',
        'pin': '12345',
        'exp': '1',
        'exp_unit': 'minutes',
    })
    key = next(iter(secrets_store))

    response = client.get(
        f'/created?key={key}',
        headers={'Host': 'attacker.example', 'X-Forwarded-Proto': 'http'},
    )

    assert b'value="https://safe.example/combo/' + key.encode() + b'"' in response.data
    monkeypatch.setitem(app.config, 'TRUSTED_HOSTS', ['safe.example'])
    assert client.get(
        f'/created?key={key}',
        headers={'Host': 'attacker.example'},
    ).status_code == 400


def test_secret_creation_rejects_payload_over_storage_budget(client, monkeypatch):
    clear_store()
    monkeypatch.setattr('app.MAX_ACTIVE_STORAGE_BYTES', 4)

    response = csrf_post(client, '/', {
        'message': 'oversize',
        'pin': '12345',
        'exp': '1',
        'exp_unit': 'minutes',
    })

    assert response.status_code == 503
    assert not secrets_store


def test_secret_creation_rejects_when_active_entry_limit_is_reached(client, monkeypatch):
    clear_store()
    monkeypatch.setattr('app.MAX_ACTIVE_SECRETS', 1)
    payload = {
        'message': 'first',
        'pin': '12345',
        'exp': '1',
        'exp_unit': 'minutes',
    }
    assert csrf_post(client, '/', payload).status_code == 302
    existing_key = next(iter(secrets_store))

    response = csrf_post(client, '/', {
        **payload,
        'message': 'second',
    })

    assert response.status_code == 503
    assert list(secrets_store) == [existing_key]


def test_chunk_upload_reserves_declared_file_size(client, monkeypatch):
    clear_store()
    monkeypatch.setattr('app.MAX_ACTIVE_STORAGE_BYTES', 4)

    response = csrf_post(client, '/upload', {
        'filename': 'file.txt',
        'chunk_idx': '0',
        'total_chunks': '1',
        'file_size': '5',
        'pin': '12345',
        'exp': '1',
        'exp_unit': 'minutes',
        'chunk': (io.BytesIO(b'x'), 'file.txt'),
    }, content_type='multipart/form-data')

    assert response.status_code == 503
    assert not secrets_store


def test_chunk_upload_rejects_bytes_above_declared_file_size(client):
    clear_store()
    first = csrf_post(client, '/upload', {
        'filename': 'file.txt',
        'chunk_idx': '0',
        'total_chunks': '2',
        'file_size': '5',
        'pin': '12345',
        'exp': '1',
        'exp_unit': 'minutes',
        'chunk': (io.BytesIO(b'abcd'), 'file.txt'),
    }, content_type='multipart/form-data')
    assert first.status_code == 200
    key = first.get_json()['key']

    second = csrf_post(client, '/upload', {
        'filename': 'file.txt',
        'chunk_idx': '1',
        'total_chunks': '2',
        'file_size': '5',
        'pin': '12345',
        'exp': '1',
        'exp_unit': 'minutes',
        'chunk': (io.BytesIO(b'ef'), 'file.txt'),
    }, content_type='multipart/form-data')

    assert second.status_code == 413
    fileinfo = storage.load(key)['files']['file.txt']
    assert fileinfo['received_bytes'] == 4
    assert fileinfo['chunks'][1] is None


def test_rate_limits_allow_reads_and_chunked_uploads(client):
    clear_store()
    previous_enabled = limiter.enabled
    previous_config = app.config['RATELIMIT_ENABLED']
    app.config['RATELIMIT_ENABLED'] = True
    limiter.enabled = True
    try:
        for _ in range(12):
            assert client.get('/').status_code == 200

        page = client.get('/')
        token = re.search(rb'name="csrf_token" value="([^"]+)"', page.data).group(1).decode()
        for _ in range(10):
            response = client.post('/', data={
                'csrf_token': token,
                'message': 'limited',
                'pin': '12345',
                'exp': '1',
                'exp_unit': 'minutes',
            })
            assert response.status_code == 302
        assert client.post('/', data={
            'csrf_token': token,
            'message': 'limited',
            'pin': '12345',
            'exp': '1',
            'exp_unit': 'minutes',
        }).status_code == 429

        for chunk_idx in range(11):
            response = csrf_post(client, '/upload', {
                'filename': 'chunked.txt',
                'chunk_idx': str(chunk_idx),
                'total_chunks': '11',
                'file_size': '11',
                'pin': '12345',
                'exp': '1',
                'exp_unit': 'minutes',
                'chunk': (io.BytesIO(b'x'), 'chunked.txt'),
            }, content_type='multipart/form-data')
            assert response.status_code == 200
    finally:
        limiter.enabled = previous_enabled
        app.config['RATELIMIT_ENABLED'] = previous_config
        clear_store()