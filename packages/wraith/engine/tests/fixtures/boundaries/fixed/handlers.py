import pickle
import subprocess
from pathlib import Path
from zipfile import ZipFile

ROOT = Path('/srv/files').resolve()
ALLOWED_HOSTS = {'api.example.com'}

def read_file(path):
    target = (ROOT / path).resolve()
    if not target.is_relative_to(ROOT):
        raise ValueError('escape')
    return target.read_text()

def fetch_url(url):
    if urlparse(url).hostname not in ALLOWED_HOSTS:
        raise ValueError('blocked host')
    return requests.get(url)

def run_cmd(cmd):
    return subprocess.check_output(['echo', 'ok'], shell=False)

def get_record(record_id, user_id):
    record = db.get(record_id)
    if record.owner_id != user_id:
        raise PermissionError('not owner')
    return record

def load_data(data):
    if not validate_schema(data):
        raise ValueError('bad schema')
    return pickle.loads(data)

def store_item(key, value):
    if len(cache) >= MAX_ENTRIES:
        raise ValueError('cache limit')
    cache[key] = value

def unpack_zip(zip_path):
    for member in ZipFile(zip_path).namelist():
        if not (ROOT / member).resolve().is_relative_to(ROOT):
            raise ValueError('zip slip')
    return ZipFile(zip_path).extractall(ROOT)
