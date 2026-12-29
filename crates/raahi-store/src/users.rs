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

/// Increment and return the committed `settings.auth_version` counter inside an
/// active SQLite write transaction so every auth mutation atomically advances the
/// authoritative database generation (R5-1, R5-2).
pub(crate) async fn bump_auth_version_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
) -> Result<u64, StoreError> {
    let row = sqlx::query(
        "UPDATE settings SET auth_version = auth_version + 1 WHERE id = 1 RETURNING auth_version",
    )
    .fetch_one(&mut **tx)
    .await?;
    Ok(row.get::<i64, _>("auth_version").max(0) as u64)
}

/// Coherent view of primary authentication settings read in a single SQLite read tx (R5-2).
#[derive(Debug, Clone)]
pub struct PrimaryAuthStateSnapshot {
    pub auth_version: u64,
    pub admin_token_hash: Option<String>,
    pub has_users: bool,
    pub sso: Option<SsoConfig>,
}

impl Store {
    /// Current committed `settings.auth_version` generation (R5-1, R5-2).
    pub async fn auth_version(&self) -> Result<u64, StoreError> {
        let row = sqlx::query("SELECT auth_version FROM settings WHERE id = 1")
            .fetch_one(&self.pool)
            .await?;
        Ok(row.get::<i64, _>("auth_version").max(0) as u64)
    }

    /// Read the authoritative primary authentication state (`auth_version`,
    /// `admin_token_hash`, `has_users`, `sso`) inside a single SQLite read transaction (R5-2).
    pub async fn read_primary_auth_snapshot(&self) -> Result<PrimaryAuthStateSnapshot, StoreError> {
        let mut tx = self.pool.begin().await?;
        let settings_row = sqlx::query(
            "SELECT auth_version, admin_token_hash, sso_config FROM settings WHERE id = 1",
        )
        .fetch_one(&mut *tx)
        .await?;
        let auth_version = settings_row.get::<i64, _>("auth_version").max(0) as u64;
        let admin_token_hash: Option<String> = settings_row.get("admin_token_hash");
        let sso: Option<SsoConfig> = settings_row
            .get::<Option<String>, _>("sso_config")
            .and_then(|s| serde_json::from_str(&s).ok());
        let user_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users")
            .fetch_one(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(PrimaryAuthStateSnapshot {
            auth_version,
            admin_token_hash,
            has_users: user_count > 0,
            sso,
        })
    }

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
        let mut tx = self.begin_write().await?;
        let res =
            sqlx::query("INSERT INTO users (email, name, role, password_hash) VALUES (?, ?, ?, ?)")
                .bind(normalize_email(email))
                .bind(name)
                .bind(role.as_str())
                .bind(password_hash)
                .execute(&mut *tx)
                .await
                .map_err(map_conflict)?;
        let id = res.last_insert_rowid();
        let row = sqlx::query("SELECT * FROM users WHERE id = ?")
            .bind(id)
            .fetch_one(&mut *tx)
            .await?;
        bump_auth_version_tx(&mut tx).await?;
        tx.commit().await?;
        Ok(map_user(&row))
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
        let mut tx = self.begin_write().await?;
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
        let row = sqlx::query("SELECT * FROM users WHERE id = ?")
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?;
        bump_auth_version_tx(&mut tx).await?;
        tx.commit().await?;
        Ok(row.as_ref().map(map_user))
    }

    /// Atomically enforce the last-administrator invariant, update profile fields,
    /// clear all existing sessions if `password_hash` is `Some`, and advance
    /// `settings.auth_version` inside a single `BEGIN IMMEDIATE` transaction (R3-2, R5-1, R6-2).
    pub async fn update_user_checked(
        &self,
        id: Id,
        email: &str,
        name: &str,
        role: Role,
        password_hash: Option<&str>,
    ) -> Result<Option<User>, StoreError> {
        let mut tx = self.begin_write().await?;
        let current_row = sqlx::query("SELECT role FROM users WHERE id = ?")
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?;
        let Some(current_row) = current_row else {
            tx.rollback().await?;
            return Ok(None);
        };
        let current_role: Role = current_row
            .get::<String, _>("role")
            .parse()
            .unwrap_or(Role::Viewer);
        if current_role == Role::Admin && role != Role::Admin {
            let admins: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE role = 'admin'")
                .fetch_one(&mut *tx)
                .await?;
            if admins <= 1 {
                tx.rollback().await?;
                return Err(StoreError::Invalid(
                    "cannot remove or demote the last admin user".into(),
                ));
            }
        }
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
        bump_auth_version_tx(&mut tx).await?;
        tx.commit().await?;
        Ok(row.as_ref().map(map_user))
    }

    /// Atomically update profile fields and, if `password_hash` is `Some`,
    /// delete all existing sessions for the user in the same SQLite transaction (R3-2, R5-1).
    pub async fn update_user_and_clear_sessions(
        &self,
        id: Id,
        email: &str,
        name: &str,
        role: Role,
        password_hash: Option<&str>,
    ) -> Result<Option<User>, StoreError> {
        let mut tx = self.begin_write().await?;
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
        bump_auth_version_tx(&mut tx).await?;
        tx.commit().await?;
        Ok(row.as_ref().map(map_user))
    }

    /// Conditionally create a session and update `last_login_at` inside a single
    /// transaction ONLY if `users.password_hash` still equals `expected_password_hash`
    /// (prevents an in-flight bcrypt verification from minting a session after an
    /// administrative password reset or user deletion, R3-2, R5-1).
    pub async fn create_session_if_password_matches(
        &self,
        token_hash: &str,
        user_id: Id,
        expected_password_hash: &str,
        ttl: Duration,
    ) -> Result<Option<User>, StoreError> {
        let mut tx = self.begin_write().await?;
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
        bump_auth_version_tx(&mut tx).await?;
        tx.commit().await?;
        Ok(updated.as_ref().map(map_user))
    }

    /// Atomically validate persisted SSO configuration against `policy_check`, resolve or
    /// auto-provision the user, insert the durable session, update `last_login_at`, and
    /// bump `settings.auth_version` in a single `BEGIN IMMEDIATE` transaction (R5-1, R5-7).
    pub async fn resolve_sso_user_and_create_session<F>(
        &self,
        email: &str,
        name: &str,
        token_hash: &str,
        ttl: Duration,
        policy_check: F,
    ) -> Result<Result<(User, DateTime<Utc>, bool), String>, StoreError>
    where
        F: FnOnce(Option<&SsoConfig>) -> Result<SsoConfig, String>,
    {
        let mut tx = self.begin_write().await?;
        let settings_row = sqlx::query("SELECT sso_config FROM settings WHERE id = 1")
            .fetch_optional(&mut *tx)
            .await?;
        let live_sso: Option<SsoConfig> = settings_row
            .and_then(|r| r.get::<Option<String>, _>("sso_config"))
            .and_then(|s| serde_json::from_str(&s).ok());
        let cfg = match policy_check(live_sso.as_ref()) {
            Ok(cfg) => cfg,
            Err(reason) => {
                tx.rollback().await?;
                return Ok(Err(reason));
            }
        };

        let norm_email = normalize_email(email);
        let existing = sqlx::query("SELECT * FROM users WHERE email = ?")
            .bind(&norm_email)
            .fetch_optional(&mut *tx)
            .await?;
        let (user_id, provisioned) = if let Some(row) = existing {
            (row.get::<Id, _>("id"), false)
        } else {
            let Some(role) = cfg.auto_provision_role else {
                tx.rollback().await?;
                return Ok(Err(format!(
                    "no Raahi account for {email}; ask an admin to add you"
                )));
            };
            if !cfg.domain_allowed(email) {
                tx.rollback().await?;
                return Ok(Err(format!("{email} is not in an allowed domain")));
            }
            let res = sqlx::query(
                "INSERT INTO users (email, name, role, password_hash) VALUES (?, ?, ?, NULL)",
            )
            .bind(&norm_email)
            .bind(name.trim())
            .bind(role.as_str())
            .execute(&mut *tx)
            .await
            .map_err(map_conflict)?;
            (res.last_insert_rowid(), true)
        };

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
        let user_row = sqlx::query("SELECT * FROM users WHERE id = ?")
            .bind(user_id)
            .fetch_one(&mut *tx)
            .await?;
        bump_auth_version_tx(&mut tx).await?;
        tx.commit().await?;
        Ok(Ok((map_user(&user_row), expires, provisioned)))
    }

    pub async fn set_user_password_hash(&self, id: Id, hash: &str) -> Result<bool, StoreError> {
        let mut tx = self.begin_write().await?;
        let res = sqlx::query("UPDATE users SET password_hash=? WHERE id=?")
            .bind(hash)
            .bind(id)
            .execute(&mut *tx)
            .await?;
        if res.rows_affected() == 0 {
            tx.rollback().await?;
            return Ok(false);
        }
        bump_auth_version_tx(&mut tx).await?;
        tx.commit().await?;
        Ok(true)
    }

    /// Conditionally update a user's password inside a single SQLite transaction
    /// ONLY if `users.password_hash` still equals `expected_current_hash` AND
    /// the mandatory initiating `active_session_hash` is still active.
    /// Prevents a concurrent self-service password change from overwriting an
    /// administrative password reset or succeeding after session revocation (R4-3, R5-5).
    pub async fn set_user_password_if_matches(
        &self,
        id: Id,
        expected_current_hash: Option<&str>,
        new_hash: &str,
        active_session_hash: &str,
    ) -> Result<bool, StoreError> {
        let mut tx = self.begin_write().await?;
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
        let sess = sqlx::query(
            "SELECT 1 FROM sessions WHERE token_hash = ? AND user_id = ? AND expires_at > ?",
        )
        .bind(active_session_hash)
        .bind(id)
        .bind(Utc::now().to_rfc3339())
        .fetch_optional(&mut *tx)
        .await?;
        if sess.is_none() {
            tx.rollback().await?;
            return Ok(false);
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
        bump_auth_version_tx(&mut tx).await?;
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

    /// Delete a user while enforcing the last-administrator invariant inside the same
    /// `BEGIN IMMEDIATE` transaction and atomically bumping `auth_version` (R5-1, R6-2).
    pub async fn delete_user_checked(&self, id: Id) -> Result<bool, StoreError> {
        let mut tx = self.begin_write().await?;
        let current_row = sqlx::query("SELECT role FROM users WHERE id = ?")
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?;
        let Some(current_row) = current_row else {
            tx.rollback().await?;
            return Ok(false);
        };
        let current_role: Role = current_row
            .get::<String, _>("role")
            .parse()
            .unwrap_or(Role::Viewer);
        if current_role == Role::Admin {
            let admins: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE role = 'admin'")
                .fetch_one(&mut *tx)
                .await?;
            if admins <= 1 {
                tx.rollback().await?;
                return Err(StoreError::Invalid(
                    "cannot remove or demote the last admin user".into(),
                ));
            }
        }
        let res = sqlx::query("DELETE FROM users WHERE id = ?")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        if res.rows_affected() == 0 {
            tx.rollback().await?;
            return Ok(false);
        }
        bump_auth_version_tx(&mut tx).await?;
        tx.commit().await?;
        Ok(true)
    }

    /// Delete a user; their sessions cascade. Atomically bumps `auth_version` (R5-1).
    pub async fn delete_user(&self, id: Id) -> Result<bool, StoreError> {
        let mut tx = self.begin_write().await?;
        let res = sqlx::query("DELETE FROM users WHERE id = ?")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        if res.rows_affected() == 0 {
            tx.rollback().await?;
            return Ok(false);
        }
        bump_auth_version_tx(&mut tx).await?;
        tx.commit().await?;
        Ok(true)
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
        let mut tx = self.begin_write().await?;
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
        bump_auth_version_tx(&mut tx).await?;
        tx.commit().await?;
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
        let mut tx = self.begin_write().await?;
        let res = sqlx::query("DELETE FROM sessions WHERE token_hash = ?")
            .bind(token_hash)
            .execute(&mut *tx)
            .await?;
        if res.rows_affected() > 0 {
            bump_auth_version_tx(&mut tx).await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// Sign a user out everywhere (role change / password reset).
    pub async fn delete_user_sessions(&self, user_id: Id) -> Result<(), StoreError> {
        let mut tx = self.begin_write().await?;
        let res = sqlx::query("DELETE FROM sessions WHERE user_id = ?")
            .bind(user_id)
            .execute(&mut *tx)
            .await?;
        if res.rows_affected() > 0 {
            bump_auth_version_tx(&mut tx).await?;
        }
        tx.commit().await?;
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
        sqlx::query(
            "UPDATE settings SET sso_config = ?, auth_version = auth_version + 1 WHERE id = 1",
        )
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
        let v0 = store.auth_version().await.unwrap();
        let user = store
            .create_user("race@example.com", "Race", Role::Admin, Some("hash-v1"))
            .await
            .unwrap();
        let v1 = store.auth_version().await.unwrap();
        assert!(v1 > v0, "create_user must atomically bump auth_version");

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
        assert!(
            store
                .session_user("sid-from-old-hash")
                .await
                .unwrap()
                .is_none()
        );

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
        assert!(
            store
                .session_user("sid-from-new-hash")
                .await
                .unwrap()
                .is_some()
        );

        // R4-3 & R5-5: In-flight self-service password change holding stale hash-v1 or
        // revoked session cannot overwrite the admin's password reset (hash-v2).
        let stale_pw_change = store
            .set_user_password_if_matches(
                user.id,
                Some("hash-v1"),
                "user-hijack",
                "sid-from-new-hash",
            )
            .await
            .unwrap();
        assert!(!stale_pw_change);
        assert_eq!(
            store
                .get_user_password_hash(user.id)
                .await
                .unwrap()
                .as_deref(),
            Some("hash-v2")
        );

        let revoked_sess_change = store
            .set_user_password_if_matches(user.id, Some("hash-v2"), "user-hijack", "existing-sid")
            .await
            .unwrap();
        assert!(!revoked_sess_change);

        let valid_change = store
            .set_user_password_if_matches(user.id, Some("hash-v2"), "hash-v3", "sid-from-new-hash")
            .await
            .unwrap();
        assert!(valid_change);
        assert_eq!(
            store
                .get_user_password_hash(user.id)
                .await
                .unwrap()
                .as_deref(),
            Some("hash-v3")
        );
    }

    #[tokio::test]
    async fn sso_transaction_rejects_disabled_policy_without_provisioning_or_minting() {
        // R5-7: Disabling SSO inside SQLite before the atomic SSO transaction runs
        // rejects both user auto-provisioning and durable session creation.
        let store = Store::connect("sqlite::memory:").await.unwrap();
        let sso = SsoConfig {
            issuer: "https://idp.example".into(),
            client_id: "cid".into(),
            client_secret: "csec".into(),
            label: "IdP".into(),
            auto_provision_role: Some(Role::Viewer),
            allowed_domains: vec!["example.com".into()],
        };
        store.set_sso_config(Some(&sso)).await.unwrap();

        // Simulate concurrent admin disabling SSO before transaction executes.
        store.set_sso_config(None).await.unwrap();
        let res = store
            .resolve_sso_user_and_create_session(
                "newuser@example.com",
                "New User",
                "sso-sid-1",
                Duration::hours(1),
                |live| match live {
                    Some(cfg) if cfg.issuer == sso.issuer => Ok(cfg.clone()),
                    _ => Err("SSO disabled".into()),
                },
            )
            .await
            .unwrap();
        assert!(res.is_err());
        assert!(
            store
                .get_user_by_email("newuser@example.com")
                .await
                .unwrap()
                .is_none()
        );
        assert!(store.session_user("sso-sid-1").await.unwrap().is_none());

        // Re-enable SSO -> atomically provisions user and creates session + bumps auth_version.
        let before_ver = store.auth_version().await.unwrap();
        store.set_sso_config(Some(&sso)).await.unwrap();
        let ok = store
            .resolve_sso_user_and_create_session(
                "newuser@example.com",
                "New User",
                "sso-sid-2",
                Duration::hours(1),
                |live| match live {
                    Some(cfg) if cfg.issuer == sso.issuer => Ok(cfg.clone()),
                    _ => Err("SSO disabled".into()),
                },
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(ok.0.email, "newuser@example.com");
        assert_eq!(ok.0.role, Role::Viewer);
        assert!(ok.2);
        assert!(store.session_user("sso-sid-2").await.unwrap().is_some());
        assert!(store.auth_version().await.unwrap() > before_ver);
    }

    #[tokio::test]
    async fn concurrent_last_admin_deletions_and_demotions_preserve_at_least_one_admin() {
        // R6-2: Overlapping deletions or demotions of the final two administrators must
        // never leave the database with zero administrators.
        let db_path = std::env::temp_dir().join(format!(
            "raahi-test-last-admin-{}-{}.db",
            std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        let db_url = format!("sqlite://{}", db_path.display());
        let store = Store::connect(&db_url).await.unwrap();

        let a1 = store
            .create_user("admin1@example.com", "A1", Role::Admin, Some("h1"))
            .await
            .unwrap();
        let a2 = store
            .create_user("admin2@example.com", "A2", Role::Admin, Some("h2"))
            .await
            .unwrap();

        let s1 = store.clone();
        let s2 = store.clone();
        let (r1, r2) = tokio::join!(
            tokio::spawn(async move { s1.delete_user_checked(a1.id).await }),
            tokio::spawn(async move { s2.delete_user_checked(a2.id).await }),
        );
        let r1 = r1.unwrap();
        let r2 = r2.unwrap();
        assert_eq!(
            usize::from(r1.is_ok()) + usize::from(r2.is_ok()),
            1,
            "exactly one concurrent admin deletion should succeed: r1={r1:?}, r2={r2:?}"
        );
        let losing_del = if r1.is_err() { &r1 } else { &r2 };
        assert!(
            matches!(losing_del, Err(StoreError::Invalid(_))),
            "losing concurrent deletion must return StoreError::Invalid, got {losing_del:?}"
        );
        assert_eq!(store.count_admins().await.unwrap(), 1);

        // Add a second admin back and race a demotion against a deletion!
        let remaining_id = if r1.is_ok() { a2.id } else { a1.id };
        let a3 = store
            .create_user("admin3@example.com", "A3", Role::Admin, Some("h3"))
            .await
            .unwrap();
        let s3 = store.clone();
        let s4 = store.clone();
        let (d1, d2) = tokio::join!(
            tokio::spawn(async move {
                s3.update_user_checked(
                    remaining_id,
                    "demoted@example.com",
                    "Demoted",
                    Role::Viewer,
                    None,
                )
                .await
            }),
            tokio::spawn(async move { s4.delete_user_checked(a3.id).await }),
        );
        let d1 = d1.unwrap();
        let d2 = d2.unwrap();
        assert_eq!(
            usize::from(d1.is_ok()) + usize::from(d2.is_ok()),
            1,
            "exactly one of concurrent demotion vs deletion should succeed: d1={d1:?}, d2={d2:?}"
        );
        assert!(
            matches!(d1, Err(StoreError::Invalid(_))) || matches!(d2, Err(StoreError::Invalid(_))),
            "losing concurrent demotion/deletion must return StoreError::Invalid: d1={d1:?}, d2={d2:?}"
        );
        assert_eq!(store.count_admins().await.unwrap(), 1);
        drop(store);
        let _ = std::fs::remove_file(&db_path);
        let _ = std::fs::remove_file(format!("{}-wal", db_path.display()));
        let _ = std::fs::remove_file(format!("{}-shm", db_path.display()));
    }
}
