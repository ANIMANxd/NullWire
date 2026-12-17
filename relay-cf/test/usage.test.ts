import { expect, it } from 'vitest';
import { FakeSql } from './fakes';
import { installUsage, recordRoute } from '../src/usage';

it('migrates existing rows once and accounts for duplicate ACK deletes and expiry', () => {
  const sql = new FakeSql() as unknown as SqlStorage;
  sql.exec('CREATE TABLE mailbox(seq INTEGER PRIMARY KEY, device_id_hex TEXT, msg_id_hex TEXT, byte_len INTEGER, expires_at INTEGER)');
  sql.exec("INSERT INTO mailbox VALUES(1,'a','x',2,1),(2,'b','x',4,2)");
  installUsage(sql);
  sql.exec("INSERT INTO mailbox VALUES(3,'a','x',8,3)");
  installUsage(sql);
  const totals = () => sql.exec('SELECT * FROM mailbox_usage ORDER BY device').toArray();
  expect(totals()[0]).toMatchObject({ n: 3, bytes: 14 });
  sql.exec("DELETE FROM mailbox WHERE device_id_hex='a' AND msg_id_hex='x'");
  expect(totals()).toEqual([{device:'',n:1,bytes:4},{device:'b',n:1,bytes:4}]);
  sql.exec('DELETE FROM mailbox WHERE expires_at < 3');
  expect(totals()).toEqual([{device:'',n:0,bytes:0}]);
});

it('recovers the ACK count after wake, refreshes duplicate routes and evicts exactly the oldest', () => {
  const sql = new FakeSql() as unknown as SqlStorage;
  sql.exec('CREATE TABLE ack_routes(msg_id_hex TEXT PRIMARY KEY,sender_device_id_hex TEXT,created_at INTEGER)');
  let count: number | undefined;
  for (let i=0; i<4096; i++) count = recordRoute(sql,count,4096,String(i),'a',1);
  count = recordRoute(sql,undefined,4096,'0','b',2);
  expect(recordRoute(sql,count,4096,'new','a',3)).toBe(4096);
  expect(sql.exec('SELECT COUNT(*) AS n FROM ack_routes').toArray()[0].n).toBe(4096);
  expect(sql.exec("SELECT sender_device_id_hex FROM ack_routes WHERE msg_id_hex IN ('0','1')").toArray()).toEqual([{sender_device_id_hex:'b'}]);
});

it('installs lookup/expiry indexes and seeds legacy rows exactly once across repeated installs', () => {
  const sql = new FakeSql() as unknown as SqlStorage;
  sql.exec('CREATE TABLE mailbox(seq INTEGER PRIMARY KEY, device_id_hex TEXT, msg_id_hex TEXT, byte_len INTEGER, expires_at INTEGER)');
  sql.exec("INSERT INTO mailbox VALUES(1,'a','x',2,10),(2,'a','y',8,10),(3,'b','z',4,10)");
  installUsage(sql);
  const globalTotals = () => sql.exec("SELECT n,bytes FROM mailbox_usage WHERE device=''").toArray()[0];
  const deviceTotals = () => sql.exec("SELECT device,n,bytes FROM mailbox_usage WHERE device<>'' ORDER BY device").toArray();
  expect(globalTotals()).toEqual({n:3,bytes:14});
  expect(deviceTotals()).toEqual([{device:'a',n:2,bytes:10},{device:'b',n:1,bytes:4}]);
  const indexes = sql.exec("SELECT name FROM sqlite_master WHERE type='index' AND name IN ('idx_mailbox_expires','idx_mailbox_ack') ORDER BY name").toArray();
  expect(indexes).toEqual([{name:'idx_mailbox_ack'},{name:'idx_mailbox_expires'}]);
  const triggers = sql.exec("SELECT name FROM sqlite_master WHERE type='trigger' ORDER BY name").toArray();
  expect(triggers).toEqual([{name:'mailbox_added'},{name:'mailbox_removed'}]);

  sql.exec("INSERT INTO mailbox VALUES(4,'a','w',5,20)");
  installUsage(sql);
  expect(globalTotals()).toEqual({n:4,bytes:19});
  expect(deviceTotals()).toEqual([{device:'a',n:3,bytes:15},{device:'b',n:1,bytes:4}]);

  sql.exec('DELETE FROM mailbox');
  expect(globalTotals()).toEqual({n:0,bytes:0});
  expect(deviceTotals()).toEqual([]);
});

it('rolls back trigger-maintained totals with the surrounding transaction', () => {
  const sql = new FakeSql() as unknown as SqlStorage;
  sql.exec('CREATE TABLE mailbox(seq INTEGER PRIMARY KEY, device_id_hex TEXT, msg_id_hex TEXT, byte_len INTEGER, expires_at INTEGER)');
  sql.exec("INSERT INTO mailbox VALUES(1,'a','x',2,1)");
  installUsage(sql);
  const globalTotals = () => sql.exec("SELECT n,bytes FROM mailbox_usage WHERE device=''").toArray()[0];
  expect(globalTotals()).toEqual({n:1,bytes:2});

  sql.exec('BEGIN');
  sql.exec("INSERT INTO mailbox VALUES(2,'a','y',8,3)");
  sql.exec('DELETE FROM mailbox WHERE seq=1');
  expect(globalTotals()).toEqual({n:1,bytes:8});
  sql.exec('ROLLBACK');
  expect(globalTotals()).toEqual({n:1,bytes:2});
  expect(sql.exec("SELECT device,n,bytes FROM mailbox_usage WHERE device<>''").toArray()).toEqual([{device:'a',n:1,bytes:2}]);
  expect(sql.exec('SELECT seq FROM mailbox').toArray()).toEqual([{seq:1}]);

  sql.exec('BEGIN');
  sql.exec('DELETE FROM mailbox WHERE seq=1');
  expect(globalTotals()).toEqual({n:0,bytes:0});
  sql.exec('ROLLBACK');
  expect(globalTotals()).toEqual({n:1,bytes:2});
  expect(sql.exec("SELECT device,n,bytes FROM mailbox_usage WHERE device<>''").toArray()).toEqual([{device:'a',n:1,bytes:2}]);
});

it('caps routes above 4096, preserves duplicate refreshes and recovers a cold count', () => {
  const sql = new FakeSql() as unknown as SqlStorage;
  sql.exec('CREATE TABLE ack_routes(msg_id_hex TEXT PRIMARY KEY,sender_device_id_hex TEXT,created_at INTEGER)');
  let count: number | undefined;
  for (let i=0; i<4110; i++) count = recordRoute(sql,count,4096,String(i),'a',1);
  expect(count).toBe(4096);
  expect(sql.exec('SELECT COUNT(*) AS n FROM ack_routes').toArray()[0].n).toBe(4096);
  expect(sql.exec("SELECT COUNT(*) AS n FROM ack_routes WHERE msg_id_hex IN ('0','13')").toArray()[0].n).toBe(0);
  expect(sql.exec("SELECT msg_id_hex FROM ack_routes ORDER BY rowid LIMIT 1").toArray()).toEqual([{msg_id_hex:'14'}]);

  count = recordRoute(sql,count,4096,'100','dup',2);
  expect(count).toBe(4096);
  expect(recordRoute(sql,count,4096,'after','a',3)).toBe(4096);
  expect(sql.exec('SELECT COUNT(*) AS n FROM ack_routes').toArray()[0].n).toBe(4096);
  expect(sql.exec("SELECT msg_id_hex FROM ack_routes WHERE msg_id_hex IN ('100','14','101') ORDER BY msg_id_hex").toArray())
    .toEqual([{msg_id_hex:'100'},{msg_id_hex:'101'}]);
  expect(sql.exec("SELECT sender_device_id_hex FROM ack_routes WHERE msg_id_hex='100'").toArray()).toEqual([{sender_device_id_hex:'dup'}]);

  expect(recordRoute(sql,undefined,4096,'cold-new','s',4)).toBe(4096);
  expect(sql.exec('SELECT COUNT(*) AS n FROM ack_routes').toArray()[0].n).toBe(4096);
  expect(sql.exec("SELECT COUNT(*) AS n FROM ack_routes WHERE msg_id_hex IN ('15','cold-new')").toArray()[0].n).toBe(1);
  const plan = sql.exec("EXPLAIN QUERY PLAN SELECT 1 FROM ack_routes WHERE msg_id_hex=?").toArray().map((r) => String(r.detail));
  expect(plan.join(' ')).toContain('SEARCH ack_routes');
});
