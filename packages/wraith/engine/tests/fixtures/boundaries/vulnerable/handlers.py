import pickle
import subprocess
from zipfile import ZipFile

def read_file(path):
    return open(path).read()

def fetch_url(url):
    return requests.get(url)

def run_cmd(cmd):
    return subprocess.check_output(cmd, shell=True)

def get_record(record_id):
    return db.get(record_id)

def load_data(data):
    return pickle.loads(data)

def store_item(key, value):
    cache[key] = value

def unpack_zip(zip_path):
    return ZipFile(zip_path).extractall('/tmp/out')
