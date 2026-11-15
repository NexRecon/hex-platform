"""Encrypted evidence in GridFS. Only opaque references leave the collector."""
import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from cryptography.fernet import Fernet


def evidence_key(path, create=False):
    target=Path(path)
    if create and not target.exists():
        target.parent.mkdir(parents=True,exist_ok=True)
        try:
            fd=os.open(str(target),os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        except FileExistsError:pass
        else:
            with os.fdopen(fd,'wb') as f:f.write(Fernet.generate_key())
    return Fernet(target.read_bytes())


class EvidenceStore:
    def __init__(self, db, key_path, create=False):
        import gridfs
        self.db=db
        self.fs=gridfs.GridFS(db,collection='protected_evidence')
        if create and not Path(key_path).exists() and db['evidence_index'].find_one({}):
            raise RuntimeError('Evidence exists but encryption key is missing; restore the key backup')
        self.cipher=evidence_key(key_path,create)
        self.meta=db['evidence_index']
    def save(self, source, source_id, parent_event_id, payload):
        body=json.dumps(payload,ensure_ascii=False,sort_keys=True).encode()
        digest=hashlib.sha256(body).hexdigest()
        eid=hashlib.sha256((source+'\0'+str(source_id)+'\0'+digest).encode()).hexdigest()
        if not self.fs.exists(eid):
            try:self.fs.put(self.cipher.encrypt(body),_id=eid,content_type='application/octet-stream')
            except Exception:
                if not self.fs.exists(eid):raise
        now=datetime.now(timezone.utc).isoformat()
        from platform_common.classification import targets
        record = payload.get('record', {})
        matched = targets({'observables': [{'type': 'url', 'value': record.get('url', '')},
                                           {'type': 'email', 'value': record.get('username', '')}]})
        observables = [{'type': 'domain' if kind == 'domain' else 'ip', 'value': value} for kind, value in matched]
        self.meta.update_one({'_id':eid},{'$setOnInsert':{'source':source,'source_id':str(source_id),
            'parent_event_id':parent_event_id,'sha256':digest,'available_at':now},
            '$set':{'last_seen':now, 'observables': observables}},upsert=True)
        return eid
    def read(self,eid):
        meta=self.meta.find_one({'_id':eid})
        if not meta:raise ValueError('الدليل غير موجود')
        data=self.cipher.decrypt(self.fs.get(eid).read())
        if hashlib.sha256(data).hexdigest()!=meta['sha256']:raise ValueError('فشل تحقق سلامة الدليل')
        return json.loads(data)
