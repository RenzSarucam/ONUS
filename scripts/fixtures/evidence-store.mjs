import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { PGlite } from '@electric-sql/pglite'

const { ddl, manifest, pdf, folder } = JSON.parse(readFileSync(0, 'utf8'))
let db = new PGlite(folder)
try {
  await db.exec('CREATE TABLE scans (id uuid PRIMARY KEY)')
  await db.exec(ddl)
  await db.query('INSERT INTO scans VALUES ($1)', [manifest.scan_id])
  const insert = () => db.query('INSERT INTO evidence_supplements VALUES ($1,$2,$3)',
    [manifest.scan_id, JSON.stringify(manifest), Buffer.from(pdf, 'base64')])
  await insert()
  await assert.rejects(insert, err => err.code === '23505')
  await db.close()
  db = new PGlite(folder)
  await db.exec('BEGIN READ ONLY')
  const { rows } = await db.query('SELECT manifest,pdf_data FROM evidence_supplements WHERE scan_id=$1', [manifest.scan_id])
  assert.deepEqual(rows[0].manifest, manifest)
  assert.equal(Buffer.from(rows[0].pdf_data).toString('base64'), pdf)
  assert.equal((await db.query('SELECT * FROM evidence_supplements WHERE scan_id<>$1', [manifest.scan_id])).rows.length, 0)
  await assert.rejects(db.exec('DELETE FROM evidence_supplements'), err => err.code === '25006')
  await db.exec('ROLLBACK')
} finally {
  await db.close()
}
