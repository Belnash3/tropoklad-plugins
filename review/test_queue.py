import base64
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

import issue_queue as Q

def item(number,body,**extra):return {'number':number,'updated_at':'2026-12-29T18:00:00Z','body':body,'state':'open',**extra}

class Queue(unittest.TestCase):
    def test_paged_queue(self):
        raw=(Path(__file__).resolve().parents[1]/'runtime/examples/atlas.pulse.tropoplugin').read_bytes()
        m=json.loads(raw);v={'schema':1,'id':m['id'],'version':m['version'],'source':'https://github.com/example/test','package_base64':base64.b64encode(raw).decode(),'sha256':hashlib.sha256(raw).hexdigest()}
        body='TROPO-SUBMISSION/1\n\n```json\n'+json.dumps(v)+'\n```\n'
        first=[item(i+1,'unrelated') for i in range(24)]+[item(30,body,pull_request={})]
        second=[item(31,body),item(32,'TROPO-SUBMISSION/1 malformed')]
        calls=[]
        def query(params):
            calls.append(params);return first if params['page']==1 else second
        out,mark=Q.scan(query,Q.START)
        self.assertEqual(len(calls),2);self.assertEqual(mark,'2026-12-29T18:00:00Z')
        self.assertEqual([i['status'] for i in out],['needs-review','invalid'])
        self.assertEqual(out[0]['sha256'],v['sha256']);self.assertNotIn('package_base64',str(out))
    def test_budget_stops_without_partial_result(self):
        with self.assertRaises(ValueError):Q.scan(lambda _: [item(i+1,'x') for i in range(25)],Q.START,pages=1)
    def test_private_dedup(self):
        with tempfile.TemporaryDirectory() as t:
            db=Q.open_db(Path(t)/'inbox')
            try:
                for _ in range(2):db.execute('INSERT OR IGNORE INTO inbox(issue,digest,data) VALUES(?,?,?)',(1,'a','{}'))
                self.assertEqual(db.execute('SELECT count(*) FROM inbox').fetchone()[0],1)
            finally:db.close()
if __name__=='__main__':unittest.main()
