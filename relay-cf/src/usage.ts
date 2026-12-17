// Call inside transactionSync after creating mailbox. Only the first migration
// aggregates legacy rows. Triggers keep totals atomic through deletes and rollback.
export function installUsage(sql: SqlStorage): void {
  sql.exec('CREATE INDEX IF NOT EXISTS idx_mailbox_expires ON mailbox(expires_at)');
  sql.exec('CREATE INDEX IF NOT EXISTS idx_mailbox_ack ON mailbox(device_id_hex,msg_id_hex)');
  // Empty string denotes the global total. Device IDs are nonempty hex.
  sql.exec('CREATE TABLE IF NOT EXISTS mailbox_usage (device TEXT PRIMARY KEY, n INTEGER NOT NULL, bytes INTEGER NOT NULL)');
  if (!sql.exec("SELECT 1 FROM mailbox_usage WHERE device=''").toArray().length) {
    sql.exec("INSERT INTO mailbox_usage SELECT '',COUNT(*),COALESCE(SUM(byte_len),0) FROM mailbox");
    sql.exec('INSERT INTO mailbox_usage SELECT device_id_hex,COUNT(*),SUM(byte_len) FROM mailbox GROUP BY device_id_hex');
  }
  sql.exec(`CREATE TRIGGER IF NOT EXISTS mailbox_added AFTER INSERT ON mailbox BEGIN
    UPDATE mailbox_usage SET n=n+1,bytes=bytes+NEW.byte_len WHERE device='';
    INSERT INTO mailbox_usage VALUES(NEW.device_id_hex,1,NEW.byte_len)
      ON CONFLICT(device) DO UPDATE SET n=n+1,bytes=bytes+NEW.byte_len;
  END`);
  sql.exec(`CREATE TRIGGER IF NOT EXISTS mailbox_removed AFTER DELETE ON mailbox BEGIN
    UPDATE mailbox_usage SET n=n-1,bytes=bytes-OLD.byte_len WHERE device IN ('',OLD.device_id_hex);
    DELETE FROM mailbox_usage WHERE device=OLD.device_id_hex AND n=0;
  END`);
}

// Only the count is disposable. Route contents stay durable through hibernation.
// Publish the new count after transactionSync returns successfully.
export function recordRoute(sql: SqlStorage, cached: number | undefined, cap: number,
  id: string, sender: string, now: number): number {
  let n = cached ?? Number(sql.exec('SELECT COUNT(*) AS n FROM ack_routes').toArray()[0].n);
  if (!sql.exec('SELECT 1 FROM ack_routes WHERE msg_id_hex=?', id).toArray().length) n++;
  sql.exec('INSERT OR REPLACE INTO ack_routes (msg_id_hex,sender_device_id_hex,created_at) VALUES (?,?,?)', id, sender, now);
  while (n > cap) {
    sql.exec('DELETE FROM ack_routes WHERE rowid=(SELECT rowid FROM ack_routes ORDER BY rowid LIMIT 1)');
    n--;
  }
  return n;
}
