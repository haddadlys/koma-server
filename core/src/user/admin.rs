use crate::config::ServerConfig;
use crate::db::Connection;

use super::jwt::{AuthMode, auth_mode};
use super::{Result, bcrypt, session};

pub async fn sync_builtin_admin(conn: &Connection, config: &ServerConfig) -> Result<()> {
    let username = config.string_value("authUsername").unwrap_or_default();
    let password = config.string_value("authPassword").unwrap_or_default();
    if auth_mode(config) != AuthMode::UiLogin || username.trim().is_empty() || password.is_empty() {
        return Ok(());
    }
    let mut rows = conn
        .query(
            "SELECT username, password FROM useraccount WHERE id = 1",
            (),
        )
        .await?;
    let Some(row) = rows.next().await? else {
        return Ok(());
    };
    let current = row.get::<String>(0)?;
    let hash = row.get::<String>(1)?;
    drop(row);
    drop(rows);
    if current == username && bcrypt::verify(&hash, &password).await {
        return Ok(());
    }
    let hash = bcrypt::encrypt_password_async(&password).await?;
    conn.execute(
        "UPDATE useraccount SET username = ?1, password = ?2 WHERE id = 1",
        (username, hash),
    )
    .await?;
    session::bump(conn, 1).await?;
    Ok(())
}
