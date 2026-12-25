from flask import (
    Flask,
    abort,
    flash,
    jsonify,
    make_response,
    redirect,
    render_template,
    request,
    send_file,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename
from cryptography.fernet import Fernet, InvalidToken
from functools import wraps
from hashlib import sha256
from io import BytesIO
import hmac
import os
import secrets
import threading
import time
import uuid
from urllib.parse import urlsplit

from flask_limiter import Limiter
from flask_limiter.util import get_remote_address


app = Flask(__name__)
production = os.environ.get('APP_ENV', os.environ.get('FLASK_ENV', '')).lower() == 'production'
render_deployment = bool(os.environ.get('RENDER') or os.environ.get('RENDER_EXTERNAL_URL'))
secret_key = os.environ.get('SECRET_KEY')
if production and not secret_key:
    if render_deployment:
        secret_key = secrets.token_urlsafe(48)
        print('WARNING: Using a generated SECRET_KEY. Set a stable SECRET_KEY in Render!')
    else:
        raise RuntimeError('SECRET_KEY environment variable must be set in production.')
public_base_url = os.environ.get('PUBLIC_BASE_URL', '').strip()
if not public_base_url and render_deployment:
    public_base_url = os.environ.get('RENDER_EXTERNAL_URL', '').strip()
if production and not public_base_url:
    if render_deployment:
        raise RuntimeError('Render deployment is missing RENDER_EXTERNAL_URL.')
    raise RuntimeError('PUBLIC_BASE_URL environment variable must be set in production.')
if public_base_url:
    parsed_public_url = urlsplit(public_base_url)
    if (
        parsed_public_url.scheme not in {'http', 'https'}
        or not parsed_public_url.hostname
        or parsed_public_url.username
        or parsed_public_url.password
        or parsed_public_url.path not in {'', '/'}
        or parsed_public_url.query
        or parsed_public_url.fragment
        or (production and parsed_public_url.scheme != 'https')
    ):
        raise RuntimeError('PUBLIC_BASE_URL must be an origin; production requires HTTPS.')
    app.config['TRUSTED_HOSTS'] = [parsed_public_url.hostname]
app.config['PUBLIC_BASE_URL'] = public_base_url.rstrip('/')
app.secret_key = secret_key or secrets.token_bytes(32)
app.config.update(
    SESSION_COOKIE_SECURE=production,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Lax',
    MAX_CONTENT_LENGTH=12 * 1024 * 1024,
)

MAX_SECRET_BYTES = 10 * 1024 * 1024
MAX_ACTIVE_STORAGE_BYTES = 64 * 1024 * 1024
MAX_ACTIVE_SECRETS = 256
MAX_FILES = 5
MAX_CHUNKS = 2048
MAX_CHUNK_BYTES = 1024 * 1024


class StorageBackend:
    """Single-process, memory-only store; never deserialize untrusted data."""

    def __init__(self):
        self.memory_store = {}

    def save(self, key, entry):
        self.memory_store[key] = entry

    def load(self, key):
        return self.memory_store.get(key)

    def delete(self, key):
        self.memory_store.pop(key, None)

    def all_keys(self):
        return list(self.memory_store)


if os.environ.get('STORAGE_MODE', 'memory') != 'memory':
    raise RuntimeError('Only STORAGE_MODE=memory is supported.')
storage = StorageBackend()
# Kept as an alias for callers and tests; there is only one underlying store.
secrets_store = storage.memory_store
secret_store_lock = threading.RLock()


def synchronized_secret_store(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        with secret_store_lock:
            return view(*args, **kwargs)
    return wrapped


fernet_key = os.environ.get('FERNET_KEY')
if not fernet_key:
    if production:
        if render_deployment:
            fernet_key = Fernet.generate_key()
            print('WARNING: Using a generated FERNET_KEY. Set a stable FERNET_KEY in Render!')
        else:
            raise RuntimeError('FERNET_KEY environment variable must be set in production.')
    else:
        fernet_key = Fernet.generate_key()
        print('WARNING: Using a generated Fernet key. Set FERNET_KEY in production!')
try:
    fernet = Fernet(fernet_key.encode() if isinstance(fernet_key, str) else fernet_key)
except (TypeError, ValueError):
    if production and render_deployment:
        fernet_key = Fernet.generate_key()
        fernet = Fernet(fernet_key)
        print('WARNING: Invalid FERNET_KEY. Using a generated key; set a stable FERNET_KEY in Render!')
    else:
        raise RuntimeError('FERNET_KEY must be a valid Fernet key.')

limiter = Limiter(
    get_remote_address,
    app=app,
    storage_uri=os.environ.get('RATELIMIT_STORAGE_URI', 'memory://'),
)


def csrf_token():
    token = session.get('_csrf_token')
    if token is None:
        token = secrets.token_urlsafe(32)
        session['_csrf_token'] = token
    return token


app.jinja_env.globals['csrf_token'] = csrf_token


@app.before_request
def protect_state_changes():
    if request.method in {'POST', 'PUT', 'PATCH', 'DELETE'}:
        supplied = request.form.get('csrf_token') or request.headers.get('X-CSRF-Token', '')
        expected = session.get('_csrf_token', '')
        if not expected or not supplied or not hmac.compare_digest(expected, supplied):
            abort(400, description='Invalid or missing CSRF token.')


def valid_expiration(exp, exp_unit):
    if not exp.isdigit() or exp_unit not in {'minutes', 'hours'}:
        return None
    value = int(exp) * (60 if exp_unit == 'hours' else 1)
    if value < 1 or value > 1440:
        return None
    return int(time.time()) + value * 60


def encrypted_file(data, mimetype):
    return {
        'chunks': [fernet.encrypt(data)],
        'mimetype': mimetype or 'application/octet-stream',
        'complete': True,
        'read': False,
    }


def entry_is_expired(entry, now=None):
    return entry['expire_at'] <= (int(time.time()) if now is None else now)


def destroy_entry(key):
    entry = storage.load(key)
    if entry:
        for fileinfo in entry.get('files', {}).values():
            fileinfo['chunks'] = [b'\0' * len(chunk) for chunk in fileinfo.get('chunks', [])]
            fileinfo['chunks'] = []
            fileinfo.pop('download_token_hash', None)
    storage.delete(key)
    secrets_store.pop(key, None)


def valid_entry(key):
    entry = storage.load(key)
    if not entry or entry.get('read') or entry_is_expired(entry):
        destroy_entry(key)
        return None
    return entry


def entry_storage_reservation(entry):
    if 'reserved_bytes' in entry:
        return entry['reserved_bytes']
    return len(entry.get('enc_message', b'')) + sum(
        fileinfo.get(
            'size',
            sum(len(chunk) for chunk in fileinfo.get('chunks', []) if chunk is not None),
        )
        for fileinfo in entry.get('files', {}).values()
    )


def storage_has_capacity(entry, key=None, additional_bytes=0):
    keys = storage.all_keys()
    is_stored = key in keys
    if len(keys) + (0 if is_stored else 1) > MAX_ACTIVE_SECRETS:
        return False
    other_reserved_bytes = sum(
        entry_storage_reservation(storage.load(stored_key))
        for stored_key in keys
        if stored_key != key
    )
    return (
        other_reserved_bytes + entry_storage_reservation(entry) + additional_bytes
        <= MAX_ACTIVE_STORAGE_BYTES
    )


def prepare_downloads(key, entry):
    downloads = {}
    for filename, fileinfo in entry.get('files', {}).items():
        token = secrets.token_urlsafe(32)
        fileinfo['download_token_hash'] = sha256(token.encode()).hexdigest()
        downloads[filename] = {
            'download_url': url_for(
                'download_file_temp', key=key, filename=filename, token=token
            ),
        }
    return downloads


def reveal_entry(key, entry):
    try:
        message = fernet.decrypt(entry['enc_message']).decode() if entry.get('enc_message') else None
    except (InvalidToken, UnicodeDecodeError):
        destroy_entry(key)
        return render_template('error.html', message='Failed to decrypt secret.')

    entry.pop('enc_message', None)
    entry['accessed'] = True
    files = prepare_downloads(key, entry)
    if not files:
        destroy_entry(key)
    else:
        storage.save(key, entry)
    return render_template('show_combo.html', message=message, files=files)


def authenticate_entry(key, entry, pin):
    if entry.get('accessed'):
        return render_template('error.html', message='Secret not found or expired.')
    if entry['attempts'] >= 3:
        destroy_entry(key)
        return render_template('error.html', message='Too many incorrect attempts. Secret destroyed.')
    if check_password_hash(entry['pin_hash'], pin):
        return reveal_entry(key, entry)
    entry['attempts'] += 1
    if entry['attempts'] >= 3:
        destroy_entry(key)
        return render_template('error.html', message='Too many incorrect attempts. Secret destroyed.')
    storage.save(key, entry)
    flash('Incorrect PIN.', 'danger')
    return render_template('enter_pin.html', key=key)


@app.route('/', methods=['GET', 'POST'])
@limiter.limit('10 per hour', methods=['POST'])
@synchronized_secret_store
def index():
    if request.method == 'POST':
        message = request.form.get('message', '').strip()
        pin = request.form.get('pin', '').strip()
        expire_at = valid_expiration(
            request.form.get('exp', '').strip(),
            request.form.get('exp_unit', 'minutes'),
        )
        files = request.files.getlist('files')
        files = [file for file in files if file and file.filename]
        if not pin:
            flash('All fields are required.', 'danger')
            return render_template('index.html'), 400
        if len(pin) != 5 or not pin.isalnum():
            flash('PIN must be 5 alphanumeric characters.', 'danger')
            return render_template('index.html'), 400
        if (not message and not files) or expire_at is None:
            flash('All fields are required and expiration must be between 1 minute and 24 hours.', 'danger')
            return render_template('index.html'), 400
        if len(message) > 2048:
            flash('Message is too long (max 2048 characters).', 'danger')
            return render_template('index.html'), 400
        if len(files) > MAX_FILES or sum(file.content_length or 0 for file in files) > MAX_SECRET_BYTES:
            flash('Too many files or total upload size exceeds 10.49 MB.', 'danger')
            return render_template('index.html'), 413

        key = str(uuid.uuid4())
        entry = {
            'pin_hash': generate_password_hash(pin),
            'expire_at': expire_at,
            'read': False,
            'attempts': 0,
            'files': {},
        }
        if message:
            entry['enc_message'] = fernet.encrypt(message.encode())
        total_size = 0
        for upload in files:
            filename = secure_filename(upload.filename)
            data = upload.read(MAX_SECRET_BYTES + 1)
            total_size += len(data)
            if not filename or len(data) > MAX_SECRET_BYTES or total_size > MAX_SECRET_BYTES:
                flash('Invalid filename or total upload size exceeds 10.49 MB.', 'danger')
                return render_template('index.html'), 413
            entry['files'][filename] = encrypted_file(data, upload.mimetype)
        entry['reserved_bytes'] = len(message.encode()) + total_size
        if not storage_has_capacity(entry):
            flash('The server is temporarily at storage capacity. Try again later.', 'danger')
            return render_template('index.html'), 503
        storage.save(key, entry)
        return redirect(url_for('created', key=key))
    return render_template('index.html')


@app.route('/combo/<key>', methods=['GET', 'POST'])
@synchronized_secret_store
def combo_secret(key):
    entry = valid_entry(key)
    if not entry:
        return render_template('error.html', message='Secret not found or expired.')
    if request.method == 'POST':
        return authenticate_entry(key, entry, request.form.get('pin', '').strip())
    return render_template('enter_pin.html', key=key)


@app.route('/upload', methods=['POST'])
@limiter.limit('120 per minute')
@synchronized_secret_store
def upload_file():
    filename = secure_filename(request.form.get('filename', ''))
    chunk = request.files.get('chunk')
    pin = request.form.get('pin', '').strip()
    message = request.form.get('message', '').strip()
    exp = request.form.get('exp', '').strip()
    exp_unit = request.form.get('exp_unit', 'minutes')
    try:
        chunk_idx = int(request.form.get('chunk_idx', ''))
        total_chunks = int(request.form.get('total_chunks', ''))
        file_size = int(request.form.get('file_size', ''))
    except ValueError:
        return 'Invalid chunk metadata', 400
    expire_at = valid_expiration(exp, exp_unit)
    if (
        not filename or not chunk or len(pin) != 5 or not pin.isalnum() or expire_at is None
        or total_chunks < 1 or total_chunks > MAX_CHUNKS
        or chunk_idx < 0 or chunk_idx >= total_chunks
        or file_size < 1 or file_size > MAX_SECRET_BYTES
    ):
        return 'Invalid upload', 400
    chunk_data = chunk.read(MAX_CHUNK_BYTES + 1)
    if not chunk_data or len(chunk_data) > MAX_CHUNK_BYTES:
        return 'Invalid chunk size', 413

    key = session.get('upload_key')
    entry = storage.load(key) if key else None
    if not entry or entry_is_expired(entry):
        key = str(uuid.uuid4())
        entry = {
            'files': {},
            'pin_hash': generate_password_hash(pin),
            'expire_at': expire_at,
            'read': False,
            'attempts': 0,
            'reserved_bytes': len(message.encode()),
        }
        if message:
            if len(message) > 2048:
                return 'Message is too long', 400
            entry['enc_message'] = fernet.encrypt(message.encode())
    elif not check_password_hash(entry['pin_hash'], pin):
        return 'Upload session PIN cannot be changed', 400

    fileinfo = entry['files'].get(filename)
    if fileinfo is None:
        if len(entry['files']) >= MAX_FILES or sum(
            info['size'] for info in entry['files'].values()
        ) + file_size > MAX_SECRET_BYTES:
            return 'Upload size exceeds 10.49 MB total or file count exceeds 5', 413
        if not storage_has_capacity(entry, key, file_size):
            return 'The server is temporarily at storage capacity', 503
        fileinfo = {
            'chunks': [None] * total_chunks,
            'size': file_size,
            'received': 0,
            'received_bytes': 0,
            'mimetype': chunk.mimetype or 'application/octet-stream',
            'complete': False,
            'read': False,
        }
        entry['files'][filename] = fileinfo
        entry['reserved_bytes'] += file_size
    elif fileinfo['size'] != file_size or len(fileinfo['chunks']) != total_chunks:
        return 'Chunk metadata does not match the existing upload', 400

    if fileinfo['chunks'][chunk_idx] is None:
        if fileinfo['received_bytes'] + len(chunk_data) > fileinfo['size']:
            return 'Uploaded chunks exceed the declared file size', 413
        fileinfo['chunks'][chunk_idx] = fernet.encrypt(chunk_data)
        fileinfo['received'] += 1
        fileinfo['received_bytes'] += len(chunk_data)
    if fileinfo['received'] == total_chunks:
        if (
            fileinfo['received_bytes'] != file_size
            or sum(len(fernet.decrypt(part)) for part in fileinfo['chunks']) != file_size
        ):
            destroy_entry(key)
            session.pop('upload_key', None)
            return 'Uploaded file size does not match its metadata', 400
        fileinfo['complete'] = True
    storage.save(key, entry)
    session['upload_key'] = key
    return jsonify({'status': 'ok', 'key': key})


@app.route('/created')
@synchronized_secret_store
def created():
    key = request.args.get('key', '')
    entry = valid_entry(key)
    if not entry:
        return render_template('error.html', message='No files found for this key.')
    file_links = [
        {
            'filename': filename,
            'link': url_for('download_file', key=key, filename=filename),
            'complete': fileinfo.get('complete', True),
        }
        for filename, fileinfo in entry.get('files', {}).items()
    ]
    share_path = url_for('combo_secret', key=key)
    base_url = app.config['PUBLIC_BASE_URL']
    share_link = f'{base_url}{share_path}' if base_url else url_for(
        'combo_secret', key=key, _external=True
    )
    return render_template(
        'created.html',
        file_links=file_links,
        share_link=share_link,
        key=key,
        expire=entry.get('expire_at'),
        expire_at=entry.get('expire_at'),
        files_still_uploading=any(not item['complete'] for item in file_links),
    )


@app.route('/download/<key>/<filename>', methods=['GET', 'POST'])
@synchronized_secret_store
def download_file(key, filename):
    entry = valid_entry(key)
    if not entry or filename not in entry.get('files', {}):
        return render_template('error.html', message='File not found or expired.')
    if request.method == 'POST':
        return authenticate_entry(key, entry, request.form.get('pin', '').strip())
    return render_template('enter_pin.html', key=key)


@app.route('/download/<key>/<filename>/<token>')
@synchronized_secret_store
def download_file_temp(key, filename, token):
    entry = valid_entry(key)
    fileinfo = entry.get('files', {}).get(filename) if entry else None
    if not entry or not entry.get('accessed') or not fileinfo or not fileinfo.get('complete'):
        return render_template('error.html', message='File not found or expired.'), 404
    expected = fileinfo.get('download_token_hash', '')
    supplied = sha256(token.encode()).hexdigest()
    if not expected or not hmac.compare_digest(expected, supplied):
        return render_template('error.html', message='File not found or expired.'), 404
    try:
        data = b''.join(fernet.decrypt(chunk) for chunk in fileinfo['chunks'])
    except InvalidToken:
        destroy_entry(key)
        return render_template('error.html', message='Failed to decrypt file.'), 500
    del entry['files'][filename]
    if not entry['files']:
        destroy_entry(key)
    else:
        storage.save(key, entry)
    response = send_file(
        BytesIO(data),
        mimetype=fileinfo['mimetype'],
        as_attachment=True,
        download_name=filename,
        max_age=0,
    )
    response.headers['Cache-Control'] = 'no-store'
    return response


@app.before_request
def cleanup_expired():
    now = int(time.time())
    with secret_store_lock:
        for key in storage.all_keys():
            entry = storage.load(key)
            if entry and entry_is_expired(entry, now):
                destroy_entry(key)


def periodic_cleanup():
    while True:
        time.sleep(600)
        cleanup_expired()


threading.Thread(target=periodic_cleanup, daemon=True).start()


@app.after_request
def add_security_headers(response):
    csp = (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
        "font-src 'self'; "
        "img-src 'self' data:; "
        "frame-ancestors 'none'; "
        "base-uri 'self'; "
        "form-action 'self';"
    )
    response.headers['Content-Security-Policy'] = csp
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['Referrer-Policy'] = 'no-referrer'
    response.headers['Cache-Control'] = 'no-store'
    if production:
        response.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains'
    return response


@app.errorhandler(404)
def not_found(_error):
    return render_template('error.html', message='Page not found.'), 404


@app.errorhandler(500)
def internal_error(_error):
    return render_template('error.html', message='An internal server error occurred.'), 500


if __name__ == '__main__':
    app.run(debug=False)
