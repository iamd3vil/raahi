//! Admin users, cookie sessions, and SSO settings. Password hashing happens in the
//! API layer; this module only stores hashes.

use chrono::{DateTime, Duration, Utc};
use raahi_core::{Id, Role, SsoConfig, User};
use sqlx::Row;
use sqlx::sqlite::SqliteRow;

use crate::rows::parse_dt;
use crate::{Store, StoreError};

pub(crate) fn map_user(r: &SqliteRow) -> User {
    User {
        id: r.get("id"),
        email: r.get("email"),
        name: r.get("name"),
        role: r.get::<String, _>("role").parse().unwrap_or(Role::Viewer),
        has_password: r.get::<Option<String>, _>("password_hash").is_some(),
        created_at: parse_dt(&r.get::<String, _>("created_at")),
        last_login_at: r
            .get::<Option<String>, _>("last_login_at")
            .map(|s| parse_dt(&s)),
    }
}

fn map_conflict(e: sqlx::Error) -> StoreError {
    match e.as_database_error() {
        Some(db) if db.is_unique_violation() => {
            StoreError::Conflict("a user with that email already exists".into())
        }
        _ => StoreError::Db(e),
    }
}

/// Emails are compared case-insensitively; store them lowercase.
pub fn normalize_email(email: &str) -> String {
    email.trim().to_ascii_lowercase()
}

impl Store {
    // ---- users ----------------------------------------------------------------
    pub async fn list_users(&self) -> Result<Vec<User>, StoreError> {
        let rows = sqlx::query("SELECT * FROM users ORDER BY id")
            .fetch_all(&self.pool)
            .await?;
        Ok(rows.iter().map(map_user).collect())
    }

    pub async fn count_users(&self) -> Result<i64, StoreError> {
        let row = sqlx::query("SELECT COUNT(*) AS n FROM users")
            .fetch_one(&self.pool)
            .await?;
        Ok(row.get("n"))
    }

    pub async fn count_admins(&self) -> Result<i64, StoreError> {
        let row = sqlx::query("SELECT COUNT(*) AS n FROM users WHERE role = 'admin'")
            .fetch_one(&self.pool)
            .await?;
        Ok(row.get("n"))
    }

    pub async fn get_user(&self, id: Id) -> Result<Option<User>, StoreError> {
        let row = sqlx::query("SELECT * FROM users WHERE id = ?")
            .bind(id)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.as_ref().map(map_user))
    }

    pub async fn get_user_by_email(&self, email: &str) -> Result<Option<User>, StoreError> {
        let row = sqlx::query("SELECT * FROM users WHERE email = ?")
            .bind(normalize_email(email))
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.as_ref().map(map_user))
    }

    /// The stored bcrypt hash for a user (None when SSO-only).
    pub async fn get_user_password_hash(&self, id: Id) -> Result<Option<String>, StoreError> {
        let row = sqlx::query("SELECT password_hash FROM users WHERE id = ?")
            .bind(id)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.and_then(|r| r.get("password_hash")))
    }

    pub async fn create_user(
        &self,
        email: &str,
        name: &str,
        role: Role,
        password_hash: Option<&str>,
    ) -> Result<User, StoreError> {
        let res =
            sqlx::query("INSERT INTO users (email, name, role, password_hash) VALUES (?, ?, ?, ?)")
                .bind(normalize_email(email))
                .bind(name)
                .bind(role.as_str())
                .bind(password_hash)
                .execute(&self.pool)
                .await
                .map_err(map_conflict)?;
        Ok(self.get_user(res.last_insert_rowid()).await?.unwrap())
    }

    /// Full update of profile fields; `password_hash = None` keeps the current one.
    pub async fn update_user(
        &self,
        id: Id,
        email: &str,
        name: &str,
        role: Role,
        password_hash: Option<&str>,
    ) -> Result<Option<User>, StoreError> {
        let res = sqlx::query(
            "UPDATE users SET email=?, name=?, role=?, \
             password_hash = COALESCE(?, password_hash) WHERE id=?",
        )
        .bind(normalize_email(email))
        .bind(name)
        .bind(role.as_str())
        .bind(password_hash)
        .bind(id)
        .execute(&self.pool)
        .await
        .map_err(map_conflict)?;
        if res.rows_affected() == 0 {
            return Ok(None);
        }
        self.get_user(id).await
    }

    /// Atomically update profile fields and, if `password_hash` is `Some`,
    /// delete all existing sessions for the user in the same SQLite transaction (R3-2).
    pub async fn update_user_and_clear_sessions(
        &self,
        id: Id,
        email: &str,
        name: &str,
        role: Role,
        password_hash: Option<&str>,
    ) -> Result<Option<User>, StoreError> {
        let mut tx = self.pool.begin().await?;
        let res = sqlx::query(
            "UPDATE users SET email=?, name=?, role=?, \
             password_hash = COALESCE(?, password_hash) WHERE id=?",
        )
        .bind(normalize_email(email))
        .bind(name)
        .bind(role.as_str())
        .bind(password_hash)
        .bind(id)
        .execute(&mut *tx)
        .await
        .map_err(map_conflict)?;
        if res.rows_affected() == 0 {
            tx.rollback().await?;
            return Ok(None);
        }
        if password_hash.is_some() {
            sqlx::query("DELETE FROM sessions WHERE user_id = ?")
                .bind(id)
                .execute(&mut *tx)
                .await?;
        }
        let row = sqlx::query("SELECT * FROM users WHERE id = ?")
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(row.as_ref().map(map_user))
    }

    /// Conditionally create a session and update `last_login_at` inside a single
    /// transaction ONLY if `users.password_hash` still equals `expected_password_hash`
    /// (prevents an in-flight bcrypt verification from minting a session after an
    /// administrative password reset or user deletion, R3-2).
    pub async fn create_session_if_password_matches(
        &self,
        token_hash: &str,
        user_id: Id,
        expected_password_hash: &str,
        ttl: Duration,
    ) -> Result<Option<User>, StoreError> {
        let mut tx = self.pool.begin().await?;
        let row = sqlx::query("SELECT * FROM users WHERE id = ?")
            .bind(user_id)
            .fetch_optional(&mut *tx)
            .await?;
        let Some(row) = row else {
            tx.rollback().await?;
            return Ok(None);
        };
        let current_hash: Option<String> = row.get("password_hash");
        if current_hash.as_deref() != Some(expected_password_hash) {
            tx.rollback().await?;
            return Ok(None);
        }
        let now = Utc::now();
        let expires = now + ttl;
        sqlx::query("DELETE FROM sessions WHERE expires_at <= ?")
            .bind(now.to_rfc3339())
            .execute(&mut *tx)
            .await?;
        sqlx::query("INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)")
            .bind(token_hash)
            .bind(user_id)
            .bind(expires.to_rfc3339())
            .execute(&mut *tx)
            .await?;
        sqlx::query("UPDATE users SET last_login_at=? WHERE id=?")
            .bind(now.to_rfc3339())
            .bind(user_id)
            .execute(&mut *tx)
            .await?;
        let updated = sqlx::query("SELECT * FROM users WHERE id = ?")
            .bind(user_id)
            .fetch_optional(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(updated.as_ref().map(map_user))
    }

    pub async fn set_user_password_hash(&self, id: Id, hash: &str) -> Result<bool, StoreError> {
        let res = sqlx::query("UPDATE users SET password_hash=? WHERE id=?")
            .bind(hash)
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected() > 0)
    }

    /// Conditionally update a user's password inside a single SQLite transaction
    /// ONLY if `users.password_hash` still equals `expected_current_hash` AND
    /// (when `active_session_hash` is provided) that session is still active.
    /// Prevents a concurrent self-service password change from overwriting an
    /// administrative password reset or revoked session (R4-3).
    pub async fn set_user_password_if_matches(
        &self,
        id: Id,
        expected_current_hash: Option<&str>,
        new_hash: &str,
        active_session_hash: Option<&str>,
    ) -> Result<bool, StoreError> {
        let mut tx = self.pool.begin().await?;
        let row = sqlx::query("SELECT password_hash FROM users WHERE id = ?")
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?;
        let Some(row) = row else {
            tx.rollback().await?;
            return Ok(false);
        };
        let current_hash: Option<String> = row.get("password_hash");
        if current_hash.as_deref() != expected_current_hash {
            tx.rollback().await?;
            return Ok(false);
        }
        if let Some(sh) = active_session_hash {
            let sess = sqlx::query(
                "SELECT 1 FROM sessions WHERE token_hash = ? AND user_id = ? AND expires_at > ?",
            )
            .bind(sh)
            .bind(id)
            .bind(Utc::now().to_rfc3339())
            .fetch_optional(&mut *tx)
            .await?;
            if sess.is_none() {
                tx.rollback().await?;
                return Ok(false);
            }
        }
        let res = sqlx::query("UPDATE users SET password_hash = ? WHERE id = ?")
            .bind(new_hash)
            .bind(id)
            .execute(&mut *tx)
            .await?;
        if res.rows_affected() == 0 {
            tx.rollback().await?;
            return Ok(false);
        }
        tx.commit().await?;
        Ok(true)
    }

    pub async fn touch_user_login(&self, id: Id) -> Result<(), StoreError> {
        sqlx::query("UPDATE users SET last_login_at=? WHERE id=?")
            .bind(Utc::now().to_rfc3339())
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Delete a user; their sessions cascade.
    pub async fn delete_user(&self, id: Id) -> Result<bool, StoreError> {
        let res = sqlx::query("DELETE FROM users WHERE id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected() > 0)
    }

    // ---- sessions -------------------------------------------------------------
    /// Record a session by the hash of its cookie token. Expired rows are pruned
    /// opportunistically here so the table stays small without a sweeper.
    pub async fn create_session(
        &self,
        token_hash: &str,
        user_id: Id,
        ttl: Duration,
    ) -> Result<DateTime<Utc>, StoreError> {
        let now = Utc::now();
        let expires = now + ttl;
        sqlx::query("DELETE FROM sessions WHERE expires_at <= ?")
            .bind(now.to_rfc3339())
            .execute(&self.pool)
            .await?;
        sqlx::query("INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)")
            .bind(token_hash)
            .bind(user_id)
            .bind(expires.to_rfc3339())
            .execute(&self.pool)
            .await?;
        Ok(expires)
    }

    /// Resolve a live session to its user (None if unknown or expired).
    pub async fn session_user(&self, token_hash: &str) -> Result<Option<User>, StoreError> {
        let row = sqlx::query(
            "SELECT u.* FROM sessions s JOIN users u ON u.id = s.user_id \
             WHERE s.token_hash = ? AND s.expires_at > ?",
        )
        .bind(token_hash)
        .bind(Utc::now().to_rfc3339())
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.as_ref().map(map_user))
    }

    pub async fn delete_session(&self, token_hash: &str) -> Result<(), StoreError> {
        sqlx::query("DELETE FROM sessions WHERE token_hash = ?")
            .bind(token_hash)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Sign a user out everywhere (role change / password reset).
    pub async fn delete_user_sessions(&self, user_id: Id) -> Result<(), StoreError> {
        sqlx::query("DELETE FROM sessions WHERE user_id = ?")
            .bind(user_id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    // ---- sso ------------------------------------------------------------------
    pub async fn get_sso_config(&self) -> Result<Option<SsoConfig>, StoreError> {
        let row = sqlx::query("SELECT sso_config FROM settings WHERE id = 1")
            .fetch_optional(&self.pool)
            .await?;
        Ok(row
            .and_then(|r| r.get::<Option<String>, _>("sso_config"))
            .and_then(|s| serde_json::from_str(&s).ok()))
    }

    pub async fn set_sso_config(&self, cfg: Option<&SsoConfig>) -> Result<(), StoreError> {
        let json = cfg.map(|c| serde_json::to_string(c).unwrap_or_default());
        sqlx::query("UPDATE settings SET sso_config = ? WHERE id = 1")
            .bind(json)
            .execute(&self.pool)
            .await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn conditional_session_creation_rejects_superseded_password_hash_atomically() {
        // R3-2: If an admin resets a user's password while an in-flight bcrypt check for
        // the old hash is running, create_session_if_password_matches must reject it.
        let store = Store::connect("sqlite::memory:").await.unwrap();
        let user = store
            .create_user("race@example.com", "Race", Role::Admin, Some("hash-v1"))
            .await
            .unwrap();
        store
            .create_session("existing-sid", user.id, Duration::hours(1))
            .await
            .unwrap();

        let updated = store
            .update_user_and_clear_sessions(
                user.id,
                "race@example.com",
                "Race",
                Role::Admin,
                Some("hash-v2"),
            )
            .await
            .unwrap();
        assert!(updated.is_some());
        assert!(store.session_user("existing-sid").await.unwrap().is_none());

        let stale = store
            .create_session_if_password_matches(
                "sid-from-old-hash",
                user.id,
                "hash-v1",
                Duration::hours(1),
            )
            .await
            .unwrap();
        assert!(stale.is_none());
        assert!(store.session_user("sid-from-old-hash").await.unwrap().is_none());

        let fresh = store
            .create_session_if_password_matches(
                "sid-from-new-hash",
                user.id,
                "hash-v2",
                Duration::hours(1),
            )
            .await
            .unwrap();
        assert!(fresh.is_some());
        assert!(store.session_user("sid-from-new-hash").await.unwrap().is_some());

        // R4-3: In-flight self-service password change holding stale hash-v1 (or revoked session)
        // cannot overwrite the admin's password reset (hash-v2).
        let stale_pw_change = store
            .set_user_password_if_matches(user.id, Some("hash-v1"), "user-hijack", Some("sid-from-new-hash"))
            .await
            .unwrap();
        assert!(!stale_pw_change);
        assert_eq!(
            store.get_user_password_hash(user.id).await.unwrap().as_deref(),
            Some("hash-v2")
        );

        let revoked_sess_change = store
            .set_user_password_if_matches(user.id, Some("hash-v2"), "user-hijack", Some("existing-sid"))
            .await
            .unwrap();
        assert!(!revoked_sess_change);

        let valid_change = store
            .set_user_password_if_matches(user.id, Some("hash-v2"), "hash-v3", Some("sid-from-new-hash"))
            .await
            .unwrap();
        assert!(valid_change);
        assert_eq!(
            store.get_user_password_hash(user.id).await.unwrap().as_deref(),
            Some("hash-v3")
        );
    }
}
