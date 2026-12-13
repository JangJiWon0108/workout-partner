"""개인 기록을 암호화해 data/ 아래에 만든다.

사용: python tools/build_vault.py <개인 폴더>
개인 폴더 구성: data/seed.json, data/passphrase.txt, inbody/<YYYY-MM-DD>_인바디.jpg
"""
import base64, io, json, os, sys, hashlib, glob
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from PIL import Image, ImageOps

ITER = 600_000
b64 = lambda b: base64.b64encode(b).decode()
src = sys.argv[1]
repo = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
out = os.path.join(repo, 'data')
os.makedirs(os.path.join(out, 'p'), exist_ok=True)

pw = open(os.path.join(src, 'data', 'passphrase.txt'), encoding='utf-8').read().strip()
seed = json.load(open(os.path.join(src, 'data', 'seed.json'), encoding='utf-8'))
salt_path = os.path.join(src, 'data', 'salt.bin')
salt = open(salt_path, 'rb').read() if os.path.exists(salt_path) else os.urandom(16)
open(salt_path, 'wb').write(salt)
key = PBKDF2HMAC(hashes.SHA256(), 32, salt, ITER).derive(pw.encode())
gcm = AESGCM(key)

def seal(data: bytes):
    iv = os.urandom(12)
    return {'iv': b64(iv), 'ct': b64(gcm.encrypt(iv, data, None))}

for f in glob.glob(os.path.join(out, 'p', '*.json')):
    os.remove(f)
photos = {}
for path in sorted(glob.glob(os.path.join(src, 'inbody', '*.jpg'))):
    date = os.path.basename(path)[:10]
    im = ImageOps.exif_transpose(Image.open(path)).convert('RGB')
    im.thumbnail((1400, 1400))
    buf = io.BytesIO(); im.save(buf, 'JPEG', quality=78)
    name = hashlib.sha256((date + b64(salt)).encode()).hexdigest()[:16]
    json.dump(seal(buf.getvalue()), open(os.path.join(out, 'p', name + '.json'), 'w'))
    photos[date] = name
seed['photos'] = photos
vault = {'v': 1, 'iter': ITER, 'salt': b64(salt), **seal(json.dumps(seed, ensure_ascii=False).encode())}
json.dump(vault, open(os.path.join(out, 'vault.json'), 'w'))
print('inbody', len(seed.get('inbody', [])), 'photos', len(photos))
