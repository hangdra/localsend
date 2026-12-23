import io
import json
import unittest
import zipfile
from unittest.mock import patch

import main


class ClipboardShareTests(unittest.TestCase):
    def setUp(self):
        self.addCleanup(main.replace_snapshot, None)
        passwords = patch.object(main, 'TRANSFER_PASSWORD', 'secret')
        passwords.start()
        self.addCleanup(passwords.stop)

    def request(self, action, body=b'', local=False, password='secret'):
        handler = object.__new__(main.RequestHandler)
        handler.is_local_client = lambda: local
        handler.headers = {'X-Clipboard-Password': password, 'Content-Length': str(len(body))}
        handler.rfile = io.BytesIO(body)
        handler.wfile = io.BytesIO()
        handler.send_response = lambda status: setattr(handler, 'status', status)
        handler.send_header = lambda *args: None
        handler.end_headers = lambda: None
        handler.send_error = handler.send_response
        if action.startswith('/'):
            handler.path = action
            handler.do_GET()
            return handler.status, handler.wfile.getvalue()
        handler.path = '/api/clipboard/' + action
        handler.do_POST()
        return handler.status, json.loads(handler.wfile.getvalue())

    def publish(self, kind, values):
        entries = [{'name': '测试.txt', 'size': len(v)} for v in values]
        body = json.dumps(dict(kind=kind, entries=entries)).encode() + b'\n' + b''.join(values)
        self.assertEqual(self.request('publish', body, local=True)[0], 200)

    def test_text_and_permissions(self):
        self.assertEqual(self.request('pull')[0], 404)
        self.assertEqual(self.request('publish')[0], 403)
        text = '你好 🌈\r\n next '
        self.publish('text', [text.encode()])
        self.assertEqual(self.request('withdraw')[0], 403)
        self.assertEqual(self.request('pull', password='bad')[0], 401)
        self.assertEqual(self.request('pull'), (200, {'text': text}))

    def test_download_and_revoke(self):
        content = b'abc' * 100000
        self.publish('files', [content])
        url = self.request('pull')[1]['url']
        self.assertEqual(self.request(url), (200, content))
        self.publish('files', [content, b''])
        self.assertEqual(self.request(url)[0], 404)
        url = self.request('pull')[1]['url']
        with zipfile.ZipFile(io.BytesIO(self.request(url)[1])) as archive:
            self.assertEqual(archive.read('测试.txt'), content)
            self.assertEqual(archive.read('测试_1.txt'), b'')
        self.request('withdraw', local=True)
        self.assertEqual(self.request(url)[0], 404)
