import gc
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import main


def form(data, password='密码', relay=False):
    body = bytearray('--test\r\nContent-Disposition: form-data; name="file"; filename="测.bin"\r\n\r\n', 'utf8')
    body.extend(data)
    fields = {'password': password}
    if relay:
        fields.update(target_ip='127.0.0.1', target_port='8086')
    for key, value in fields.items():
        body.extend(f'\r\n--test\r\nContent-Disposition: form-data; name="{key}"\r\n\r\n{value}'.encode())
    return body + b'\r\n--test--\r\n'


class UploadTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)
        config = patch.multiple(main, RECV_DIR=temp.name, TRANSFER_PASSWORD='密码')
        config.start()
        self.addCleanup(config.stop)

    def request(self, body, relay=False, **headers):
        h = object.__new__(main.RequestHandler)
        h.is_local_client = lambda: False
        h.path = '/api/send' if relay else '/api/upload_to_host'
        h.headers = {'Content-Type': 'multipart/form-data; boundary="test"',
                     'Content-Length': str(len(body)), **headers}
        h.rfile = io.BytesIO(body)
        result = []
        h.send_json = lambda data, status=200: result.append((status, data))
        h.do_POST()
        self.assertEqual(len(result), 1)
        return result[0], h.rfile.tell()

    def test_split_markers_and_duplicate_name(self):
        data = bytes(range(256)) * 300 + b'\r\n--testOther\r\n'
        with patch.object(main, 'CHUNK_SIZE', 7):
            self.assertEqual(self.request(form(data))[0][0], 200)
        self.assertEqual(self.request(form(b''))[0][0], 200)
        self.assertEqual((self.folder/'测.bin').read_bytes(), data)
        self.assertEqual((self.folder/'测_1.bin').read_bytes(), b'')

    def test_password_and_cleanup(self):
        body = form(b'abc')
        self.assertEqual(self.request(body, **{'X-Upload-Password':'bad'})[1], 0)
        self.assertEqual(self.request(form(b'abc', 'wrong'))[0][0], 401)
        self.assertEqual(self.request(body[:-5])[0][0], 400)
        self.assertEqual(self.request(body, **{'Content-Length':str(len(body)+2)})[0][0], 400)
        self.assertEqual(self.request(form(b'x','x'*8193))[0][0], 400)
        self.assertEqual(list(self.folder.iterdir()), [])
        self.assertEqual(self.request(body, **{'X-Upload-Password':main.quote('密码')})[0][0], 200)

    def test_relay(self):
        def send(path, target, port, filename, password):
            self.assertEqual(Path(path).read_bytes(), b'abc')
            self.assertEqual((target, port, filename, password), ('127.0.0.1',8086,'测.bin','密码'))
            return False, 'failed'
        with patch.object(main, 'send_file', send):
            self.assertEqual(self.request(form(b'abc', relay=True), True)[0][1]['error'], 'failed')
        self.assertEqual(list(self.folder.iterdir()), [])

    def test_no_hard_links(self):
        import errno
        with patch.object(main.os, 'link', side_effect=OSError(errno.ENOTSUP, 'unsupported')):
            for value in (b'one', b'two'):
                self.assertEqual(self.request(form(value))[0][0], 200)
        self.assertEqual((self.folder/'测.bin').read_bytes(), b'one')
        self.assertEqual((self.folder/'测_1.bin').read_bytes(), b'two')

    def test_limit(self):
        with patch.object(main, 'upload_slots', main.threading.Semaphore(0)):
            result, consumed = self.request(form(b'abc'))
            self.assertEqual((result[0],consumed), (503,0))

    def test_path_lock_lifetime(self):
        lock = main.sha_path_lock('test')
        self.assertIs(lock, main.sha_path_lock('test'))
        del lock
        gc.collect()
        self.assertNotIn('test', main.sha_path_locks)
