"""Verify the additive operator migration against an unpublished disposable PostgreSQL."""
import argparse
from pathlib import Path
import secrets
import subprocess
import time


VERIFY = r'''
import json, os, subprocess, uuid
import psycopg2
from datetime import datetime, timezone

subprocess.run(['python','-m','alembic','upgrade','ab19f0c2d671'],check=True)
connection = psycopg2.connect(os.environ['DATABASE_URL'])
owner, app, approval, scan, report = [str(uuid.uuid4()) for _ in range(5)]
with connection, connection.cursor() as cursor:
    cursor.execute('INSERT INTO users (id,email,email_verified) VALUES (%s,%s,true)',(owner,'operator@fixture.invalid'))
    cursor.execute('INSERT INTO applications (id,owner_id,name,domain,developer_contact,created_at) VALUES (%s,%s,%s,%s,%s,now())',(app,owner,'Synthetic application','fixture.example','developer@fixture.invalid'))
    cursor.execute("INSERT INTO assessment_approvals (id,application_id,owner_id,approved_by,evidence_reference,evidence_sha256,operator_attested,modules,starts_at,expires_at,created_at) VALUES (%s,%s,%s,%s,%s,%s,true,%s::jsonb,now()-interval '1 hour',now()+interval '1 hour',now())",(approval,app,owner,'Fixture developer','fixture://approval','a'*64,json.dumps(['headers','ssl_tls','tech_fingerprint'])))
    cursor.execute("INSERT INTO scans (id,domain,status,authorized,credentialed,scan_type,user_id,approval_id,created_at) VALUES (%s,%s,'complete',true,false,'quick',%s,%s,now())",(scan,'fixture.example',owner,approval))
    cursor.execute('INSERT INTO reports (id,scan_id,pdf_data) VALUES (%s,%s,%s)',(report,scan,psycopg2.Binary(b'%PDF-synthetic-preservation-fixture')))

columns = ['authorization_policy','target_url','authorization_confirmed_at','authorized_modules','authorization_digest']
def snapshot():
    with connection.cursor() as cursor:
        cursor.execute("SELECT tablename FROM pg_tables WHERE schemaname='public' AND tablename <> 'alembic_version' ORDER BY tablename")
        result = {}
        for (name,) in cursor.fetchall():
            expression = 'to_jsonb(t) - %s::text[]' if name == 'scans' else 'to_jsonb(t)'
            cursor.execute('SELECT ('+expression+')::text FROM "'+name+'" t ORDER BY 1', (columns,) if name == 'scans' else ())
            result[name] = cursor.fetchall()
        return result

before = snapshot()
connection.commit()
subprocess.run(['python','-m','alembic','upgrade','head'],check=True)
assert snapshot() == before, 'Existing data changed during migration'
with connection.cursor() as cursor:
    cursor.execute('SELECT authorization_policy,target_url,authorization_confirmed_at,authorized_modules,authorization_digest FROM scans')
    assert cursor.fetchall() == [(None,None,None,None,None)]
connection.close()

from database import SessionLocal
from models import Scan, ScanStatus
from engagements import confirmation_digest
from tasks.dispatch import require_scan_scope
from tasks.base_task import module_ids_for_mode
with SessionLocal() as db:
    record = Scan(id=uuid.uuid4(),user_id=uuid.UUID(owner),domain='192.168.1.20',target_url='http://192.168.1.20:8080/App/',authorized=True,credentialed=False,scan_type='quick',status=ScanStatus.running,authorization_policy='operator_confirmation',authorization_confirmed_at=datetime.now(timezone.utc),authorized_modules=module_ids_for_mode('quick'))
    record.authorization_digest = confirmation_digest(record)
    db.add(record)
    db.commit()
    db.refresh(record)
    require_scan_scope(db,record,record.domain,None)
print('PASS: historical accounts, scans, PDFs and approvals preserved; legacy fields NULL; native persisted confirmation revalidated.')
'''


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--app-image', required=True)
    parser.add_argument('--postgres-image', default='postgres:16-alpine')
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    pg = subprocess.check_output(['docker','run','--pull=never','--detach','--rm','--network','none',
        '--tmpfs','/var/lib/postgresql/data:size=96m','--memory','384m','--pids-limit','128',
        '-e','POSTGRES_HOST_AUTH_METHOD=trust','-e','POSTGRES_USER=review','-e','POSTGRES_DB=review',args.postgres_image],text=True).strip()
    try:
        for _ in range(30):
            if subprocess.run(['docker','exec',pg,'pg_isready','-U','review','-d','review'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL).returncode == 0:
                break
            time.sleep(1)
        else:
            raise RuntimeError('Disposable database not ready')
        command = ['docker','run','--pull=never','--rm','-i','--network',f'container:{pg}',
            '--read-only','--tmpfs','/tmp:size=32m','--cap-drop','ALL','--security-opt','no-new-privileges',
            '--memory','512m','--pids-limit','128','--workdir','/review','-e','PYTHONPATH=/review/backend',
            '-e',f'SECRET_KEY={secrets.token_hex(32)}','-e','OPERATOR_EMAILS=operator@fixture.invalid',
            '-e','DATABASE_URL=postgresql://review:fixture-only-password-000000000000@127.0.0.1/review']
        for name in ('backend','migrations','alembic.ini'):
            command += ['--mount',f'type=bind,source={root/name},target=/review/{name},readonly']
        subprocess.run([*command,'--entrypoint','python',args.app_image,'-'],input=VERIFY,text=True,check=True)
    finally:
        subprocess.run(['docker','stop',pg],check=True,stdout=subprocess.DEVNULL)


if __name__ == '__main__':
    main()
