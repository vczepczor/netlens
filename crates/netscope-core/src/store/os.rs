//! Persistence of the OS guess from SYN scans (M7).

use super::{Store, StoreError, now_ms};
use crate::portscan::os_guess::OsGuess;

impl Store {
    /// Remember the latest OS guess for `ip` (replaces an older one).
    pub async fn save_os_guess(
        &self,
        scan_id: u32,
        ip: &str,
        guess: &OsGuess,
    ) -> Result<(), StoreError> {
        let json = serde_json::to_string(guess).unwrap_or_default();
        sqlx::query(
            "INSERT INTO host_os (ip, guess_json, scan_id, seen_ms) VALUES (?, ?, ?, ?)
             ON CONFLICT(ip) DO UPDATE SET guess_json = excluded.guess_json,
                scan_id = excluded.scan_id, seen_ms = excluded.seen_ms",
        )
        .bind(ip)
        .bind(json)
        .bind(i64::from(scan_id))
        .bind(now_ms())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// The latest OS guess for `ip`, if a SYN scan ever produced one.
    pub async fn os_guess(&self, ip: &str) -> Result<Option<OsGuess>, StoreError> {
        let json: Option<String> =
            sqlx::query_scalar("SELECT guess_json FROM host_os WHERE ip = ?")
                .bind(ip)
                .fetch_optional(&self.pool)
                .await?;
        Ok(json.and_then(|j| serde_json::from_str(&j).ok()))
    }
}

#[cfg(test)]
mod tests {
    use crate::portscan::os_guess::{OsFamily, guess};
    use crate::store::Store;

    #[tokio::test]
    async fn latest_guess_wins() {
        let store = Store::in_memory().await.unwrap();
        assert_eq!(store.os_guess("192.168.1.5").await.unwrap(), None);
        store
            .save_os_guess(1, "192.168.1.5", &guess(64, 1024, &[2, 4, 5, 0xb4]))
            .await
            .unwrap();
        store
            .save_os_guess(2, "192.168.1.5", &guess(128, 65_535, &[2, 4, 5, 0xb4]))
            .await
            .unwrap();
        let saved = store.os_guess("192.168.1.5").await.unwrap().unwrap();
        assert_eq!(saved.family, OsFamily::Windows);
        assert_eq!(saved.ttl, 128);
    }
}
