use std::fs;
use std::path::PathBuf;
use std::sync::Mutex;

use tauri::{AppHandle, Manager, State};
use tauri_plugin_dialog::DialogExt;
use uuid::Uuid;
use vault_core::{
    b64_decode, b64_encode, generate_password, FileMeta, Item, UnlockedVault, VaultFile,
    MAX_FILE_BYTES,
};

/// Encoded-length ceiling for a 100 MiB file, checked before decoding so
/// a hostile IPC payload cannot force a huge allocation first.
const MAX_B64_LEN: usize = (MAX_FILE_BYTES + 2) / 3 * 4 + 4;
/// Imported vault files larger than this are refused before reading.
const MAX_IMPORT_BYTES: u64 = 2 * 1024 * 1024 * 1024;

struct Session {
    vault: UnlockedVault,
    /// Exact vault-file bytes this session is based on. Persist refuses
    /// to overwrite if the file changed meanwhile (sync pull, second
    /// instance), instead of clobbering the newer copy with stale state.
    base: Vec<u8>,
}

#[derive(Default)]
struct AppState {
    session: Mutex<Option<Session>>,
}

fn vault_path(app: &AppHandle) -> Result<PathBuf, String> {
    let dir = app.path().app_data_dir().map_err(|e| e.to_string())?;
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    Ok(dir.join("vault.evault.json"))
}

/// Basename-only suggested file name for save dialogs. The frontend
/// never supplies a path; even a suggested name is stripped of any
/// directory components and characters Windows forbids.
fn safe_file_name(name: &str) -> String {
    let base = name.rsplit(['/', '\\']).next().unwrap_or("file");
    let cleaned: String = base
        .chars()
        .map(|c| {
            if c.is_control() || matches!(c, '<' | '>' | ':' | '"' | '|' | '?' | '*') {
                '_'
            } else {
                c
            }
        })
        .collect();
    let trimmed = cleaned.trim().trim_start_matches('.').trim_end_matches(['.', ' ']);
    if trimmed.is_empty() {
        "file".to_string()
    } else {
        trimmed.chars().take(200).collect()
    }
}

/// Save dialog opened on the Rust side: the only path ever written to
/// is the one the user picks here. None = user cancelled.
fn pick_save_path(app: &AppHandle, suggested_name: &str, json_filter: bool) -> Result<Option<PathBuf>, String> {
    let mut dialog = app
        .dialog()
        .file()
        .set_file_name(safe_file_name(suggested_name));
    if json_filter {
        dialog = dialog.add_filter("MyVault", &["json"]);
    }
    match dialog.blocking_save_file() {
        Some(path) => path.into_path().map(Some).map_err(|e| e.to_string()),
        None => Ok(None),
    }
}

/// Atomic write: unpredictable temp file in the same directory, created
/// exclusively (never following a pre-planted symlink) with restrictive
/// permissions from the start, fsynced, then renamed over the target.
fn write_atomic(path: &PathBuf, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;
    let dir = path
        .parent()
        .map(|d| d.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."));
    let mut attempt = 0;
    let (tmp, mut file) = loop {
        attempt += 1;
        if attempt > 16 {
            return Err("could not create a temporary file".into());
        }
        let candidate = dir.join(format!(".myvault-tmp-{}", uuid::Uuid::new_v4()));
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&candidate) {
            Ok(f) => break (candidate, f),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e.to_string()),
        }
    };
    let result = (|| -> Result<(), String> {
        file.write_all(bytes).map_err(|e| e.to_string())?;
        file.sync_all().map_err(|e| e.to_string())?;
        drop(file);
        fs::rename(&tmp, path).map_err(|e| e.to_string())?;
        #[cfg(unix)]
        {
            if let Ok(dir_file) = fs::File::open(&dir) {
                let _ = dir_file.sync_all();
            }
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

fn persist(app: &AppHandle, session: &mut Session) -> Result<(), String> {
    let path = vault_path(app)?;
    let current = fs::read(&path).unwrap_or_default();
    if current != session.base {
        return Err(
            "The vault changed on this device (sync or another instance). Locked to avoid overwriting the newer copy — unlock again."
                .into(),
        );
    }
    let file = session.vault.serialize().map_err(|e| e.to_string())?;
    let bytes = file.to_bytes().map_err(|e| e.to_string())?;
    write_atomic(&path, &bytes)?;
    session.base = bytes;
    Ok(())
}

/// Persist, locking the session if the on-disk vault moved under us:
/// in-memory state was already mutated, so it must not be retried.
fn persist_or_lock(
    app: &AppHandle,
    guard: &mut Option<Session>,
) -> Result<(), String> {
    let session = guard.as_mut().ok_or("Vault is locked.")?;
    match persist(app, session) {
        Ok(()) => Ok(()),
        Err(e) => {
            if e.contains("changed on this device") {
                *guard = None;
            }
            Err(e)
        }
    }
}

#[tauri::command]
fn vault_exists(app: AppHandle) -> Result<bool, String> {
    Ok(vault_path(&app)?.exists())
}

/// Creates a new vault. Returns the recovery key (shown once by the UI).
#[tauri::command]
fn create_vault(
    app: AppHandle,
    state: State<AppState>,
    password: String,
) -> Result<String, String> {
    if vault_path(&app)?.exists() {
        return Err("A vault already exists on this device.".into());
    }
    let (vault, file, recovery) = UnlockedVault::create(&password).map_err(|e| e.to_string())?;
    let bytes = file.to_bytes().map_err(|e| e.to_string())?;
    write_atomic(&vault_path(&app)?, &bytes)?;
    *state.session.lock().unwrap() = Some(Session { vault, base: bytes });
    Ok(recovery)
}

#[tauri::command]
fn unlock(app: AppHandle, state: State<AppState>, password: String) -> Result<(), String> {
    // Reload if the file is replaced while Argon2 runs (sync pull).
    for _ in 0..3 {
        let base = fs::read(vault_path(&app)?).map_err(|e| e.to_string())?;
        let file = VaultFile::from_bytes(&base).map_err(|e| e.to_string())?;
        let vault =
            UnlockedVault::unlock_with_password(&file, &password).map_err(|e| e.to_string())?;
        if fs::read(vault_path(&app)?).unwrap_or_default() == base {
            *state.session.lock().unwrap() = Some(Session { vault, base });
            return Ok(());
        }
    }
    Err("The vault kept changing while unlocking. Try again.".into())
}

#[tauri::command]
fn unlock_recovery(
    app: AppHandle,
    state: State<AppState>,
    recovery_key: String,
) -> Result<(), String> {
    for _ in 0..3 {
        let base = fs::read(vault_path(&app)?).map_err(|e| e.to_string())?;
        let file = VaultFile::from_bytes(&base).map_err(|e| e.to_string())?;
        let vault = UnlockedVault::unlock_with_recovery_key(&file, &recovery_key)
            .map_err(|e| e.to_string())?;
        if fs::read(vault_path(&app)?).unwrap_or_default() == base {
            *state.session.lock().unwrap() = Some(Session { vault, base });
            return Ok(());
        }
    }
    Err("The vault kept changing while unlocking. Try again.".into())
}

#[tauri::command]
fn lock(state: State<AppState>) {
    // Dropping the session zeroizes the vault key.
    *state.session.lock().unwrap() = None;
}

#[tauri::command]
fn is_unlocked(state: State<AppState>) -> bool {
    state.session.lock().unwrap().is_some()
}

#[tauri::command]
fn list_items(state: State<AppState>) -> Result<Vec<Item>, String> {
    let guard = state.session.lock().unwrap();
    let session = guard.as_ref().ok_or("Vault is locked.")?;
    Ok(session.vault.items().to_vec())
}

#[tauri::command]
fn save_item(app: AppHandle, state: State<AppState>, item: Item) -> Result<Vec<Item>, String> {
    let mut guard = state.session.lock().unwrap();
    let session = guard.as_mut().ok_or("Vault is locked.")?;
    session.vault.upsert(item);
    persist_or_lock(&app, &mut guard)?;
    Ok(guard.as_ref().unwrap().vault.items().to_vec())
}

#[tauri::command]
fn delete_item(app: AppHandle, state: State<AppState>, id: Uuid) -> Result<Vec<Item>, String> {
    let mut guard = state.session.lock().unwrap();
    let session = guard.as_mut().ok_or("Vault is locked.")?;
    session.vault.delete(id).map_err(|e| e.to_string())?;
    persist_or_lock(&app, &mut guard)?;
    Ok(guard.as_ref().unwrap().vault.items().to_vec())
}

/// Encrypt and store a new file (bytes arrive base64-encoded over IPC).
/// Returns the updated item list.
#[tauri::command]
fn upload_file(
    app: AppHandle,
    state: State<AppState>,
    meta: FileMeta,
    data_b64: String,
) -> Result<Vec<Item>, String> {
    if data_b64.len() > MAX_B64_LEN {
        return Err("file exceeds maximum size of 100 MB".into());
    }
    let data = b64_decode(&data_b64).map_err(|e| e.to_string())?;
    let mut guard = state.session.lock().unwrap();
    let session = guard.as_mut().ok_or("Vault is locked.")?;
    session
        .vault
        .add_file(meta, &data)
        .map_err(|e| e.to_string())?;
    persist_or_lock(&app, &mut guard)?;
    Ok(guard.as_ref().unwrap().vault.items().to_vec())
}

/// Replace a file's contents/name/mime. Returns the updated item list.
#[tauri::command]
fn replace_file(
    app: AppHandle,
    state: State<AppState>,
    id: Uuid,
    name: String,
    mime: String,
    data_b64: String,
) -> Result<Vec<Item>, String> {
    if data_b64.len() > MAX_B64_LEN {
        return Err("file exceeds maximum size of 100 MB".into());
    }
    let data = b64_decode(&data_b64).map_err(|e| e.to_string())?;
    let mut guard = state.session.lock().unwrap();
    let session = guard.as_mut().ok_or("Vault is locked.")?;
    session
        .vault
        .replace_file(id, name, mime, &data)
        .map_err(|e| e.to_string())?;
    persist_or_lock(&app, &mut guard)?;
    Ok(guard.as_ref().unwrap().vault.items().to_vec())
}

/// Decrypt a file and return its bytes base64-encoded (e.g. for image
/// previews). Nothing is written to disk.
#[tauri::command]
fn get_file_data(state: State<AppState>, id: Uuid) -> Result<String, String> {
    let guard = state.session.lock().unwrap();
    let session = guard.as_ref().ok_or("Vault is locked.")?;
    let data = session.vault.file_data(id).map_err(|e| e.to_string())?;
    Ok(b64_encode(&data))
}

/// Decrypt a file and write the plaintext only to the path the user
/// picks in the Rust-side save dialog. The frontend passes no path.
#[tauri::command]
async fn download_file(app: AppHandle, state: State<'_, AppState>, id: Uuid) -> Result<bool, String> {
    let (name, data) = {
        let guard = state.session.lock().unwrap();
        let session = guard.as_ref().ok_or("Vault is locked.")?;
        let name = session
            .vault
            .items()
            .iter()
            .find_map(|i| match i {
                Item::File { id: fid, name, .. } if *fid == id => Some(name.clone()),
                _ => None,
            })
            .unwrap_or_else(|| "file".to_string());
        let data = session.vault.file_data(id).map_err(|e| e.to_string())?;
        (name, data)
    };
    let Some(dest) = pick_save_path(&app, &name, false)? else {
        return Ok(false);
    };
    write_atomic(&dest, &data)?;
    Ok(true)
}

#[tauri::command]
fn change_password(
    app: AppHandle,
    state: State<AppState>,
    current: String,
    new: String,
) -> Result<(), String> {
    let mut guard = state.session.lock().unwrap();
    let session = guard.as_mut().ok_or("Vault is locked.")?;
    session
        .vault
        .change_password(&current, &new)
        .map_err(|e| e.to_string())?;
    persist_or_lock(&app, &mut guard)
}

#[tauri::command]
/// Re-wrap the vault key under a fresh recovery key (master password
/// required). Returns the new key to show once. If persisting fails,
/// the previous wrap is restored so the saved file and memory agree
/// and the never-shown new key is simply discarded.
#[tauri::command]
fn regenerate_recovery_key(
    app: AppHandle,
    state: State<AppState>,
    password: String,
) -> Result<String, String> {
    let mut guard = state.session.lock().unwrap();
    let session = guard.as_mut().ok_or("Vault is locked.")?;
    let (recovery, previous) = session
        .vault
        .regenerate_recovery_key(&password)
        .map_err(|e| e.to_string())?;
    if let Err(e) = persist(&app, session) {
        session.vault.restore_recovery_wrap(previous);
        if e.contains("changed on this device") {
            *guard = None;
        }
        return Err(e);
    }
    Ok(recovery)
}

fn generate(length: usize, symbols: bool) -> String {
    generate_password(length.clamp(8, 128), symbols)
}

/// Copy the (already encrypted) vault file to a backup path the user
/// picks in the Rust-side save dialog.
#[tauri::command]
async fn export_backup(app: AppHandle, state: State<'_, AppState>) -> Result<bool, String> {
    if state.session.lock().unwrap().is_none() {
        return Err("Vault is locked.".into());
    }
    let src = vault_path(&app)?;
    let bytes = fs::read(&src).map_err(|e| e.to_string())?;
    // Validate before exporting so we never hand back a corrupt backup.
    VaultFile::from_bytes(&bytes).map_err(|e| e.to_string())?;
    let Some(dest) = pick_save_path(&app, "vault-backup.evault.json", true)? else {
        return Ok(false);
    };
    write_atomic(&dest, &bytes)?;
    Ok(true)
}


#[derive(serde::Serialize)]
struct VaultBackupInfo {
    id: String,
    at: u64,
    label: String,
    protected: bool,
}

fn backup_dir(app: &AppHandle) -> Result<PathBuf, String> {
    Ok(vault_path(app)?
        .parent()
        .map(|d| d.to_path_buf())
        .unwrap_or_else(|| PathBuf::from(".")))
}

/// Timestamped local backups: vault-backup-<millis>-<rand>-<kind>-<label>.evault.json
/// Routine backups rotate (newest 5); protected conflict losers never do.
fn backup_current_vault(
    app: &AppHandle,
    label: &str,
    protected: bool,
) -> Result<(), String> {
    let dest = vault_path(app)?;
    if !dest.exists() {
        return Ok(());
    }
    let old = fs::read(&dest).map_err(|e| e.to_string())?;
    let at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let safe_label: String = label
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' { c } else { '-' })
        .collect();
    let name = format!(
        "vault-backup-{}-{}-{}-{}.evault.json",
        at,
        &uuid::Uuid::new_v4().to_string()[..8],
        if protected { "protected" } else { "routine" },
        safe_label
    );
    // Abort the replace if the backup cannot be written.
    write_atomic(&backup_dir(app)?.join(name), &old)?;
    let backups = list_backups(app)?;
    let routine: Vec<_> = backups.iter().filter(|b| !b.protected).collect();
    for old_backup in routine.iter().skip(5) {
        let _ = fs::remove_file(backup_dir(app)?.join(&old_backup.id));
    }
    Ok(())
}

fn parse_backup_name(name: &str) -> Option<VaultBackupInfo> {
    if name == "vault.previous.evault.json" {
        return Some(VaultBackupInfo {
            id: name.into(),
            at: 0,
            label: "previous".into(),
            protected: false,
        });
    }
    let rest = name.strip_prefix("vault-backup-")?.strip_suffix(".evault.json")?;
    let mut parts = rest.splitn(4, '-');
    let at: u64 = parts.next()?.parse().ok()?;
    let _rand = parts.next()?;
    let kind = parts.next()?;
    let label = parts.next().unwrap_or("backup").to_string();
    Some(VaultBackupInfo {
        id: name.into(),
        at,
        label,
        protected: kind == "protected",
    })
}

fn list_backups(app: &AppHandle) -> Result<Vec<VaultBackupInfo>, String> {
    let dir = backup_dir(app)?;
    let mut out = Vec::new();
    if let Ok(entries) = fs::read_dir(&dir) {
        for entry in entries.flatten() {
            if let Some(name) = entry.file_name().to_str() {
                if let Some(info) = parse_backup_name(name) {
                    out.push(info);
                }
            }
        }
    }
    out.sort_by(|a, b| b.at.cmp(&a.at));
    Ok(out)
}

#[tauri::command]
fn list_vault_backups(app: AppHandle) -> Result<Vec<VaultBackupInfo>, String> {
    list_backups(&app)
}

#[tauri::command]
fn restore_vault_backup(
    app: AppHandle,
    state: State<AppState>,
    id: String,
) -> Result<(), String> {
    // id is a bare file name from list_vault_backups, never a path.
    if id.contains('/') || id.contains('\\') || parse_backup_name(&id).is_none() {
        return Err("invalid backup id".into());
    }
    let mut guard = state.session.lock().unwrap();
    let bytes = fs::read(backup_dir(&app)?.join(&id)).map_err(|e| e.to_string())?;
    if bytes.len() as u64 > MAX_IMPORT_BYTES {
        return Err("vault backup is too large".into());
    }
    VaultFile::from_bytes(&bytes).map_err(|e| e.to_string())?;
    backup_current_vault(&app, "pre-restore", false)?;
    write_atomic(&vault_path(&app)?, &bytes)?;
    *guard = None;
    Ok(())
}

#[tauri::command]
fn delete_vault_backup(app: AppHandle, id: String) -> Result<(), String> {
    if id.contains('/') || id.contains('\\') || parse_backup_name(&id).is_none() {
        return Err("invalid backup id".into());
    }
    fs::remove_file(backup_dir(&app)?.join(&id)).map_err(|e| e.to_string())
}

/// Replace the local vault with an imported encrypted backup, then lock.
/// The imported file is validated as a vault file first; unlocking still
/// requires its master password / recovery key.
#[tauri::command]
async fn import_backup(app: AppHandle, state: State<'_, AppState>) -> Result<bool, String> {
    // Open dialog on the Rust side; the frontend passes no path.
    let Some(src) = app
        .dialog()
        .file()
        .add_filter("MyVault", &["json"])
        .blocking_pick_file()
    else {
        return Ok(false);
    };
    let src = src.into_path().map_err(|e| e.to_string())?;
    // Hold the session lock for the whole replace so an in-flight
    // autosave cannot persist the old vault over the imported one.
    let mut guard = state.session.lock().unwrap();
    let meta = fs::metadata(&src).map_err(|e| e.to_string())?;
    if meta.len() > MAX_IMPORT_BYTES {
        return Err("imported file is too large".into());
    }
    let bytes = fs::read(&src).map_err(|e| e.to_string())?;
    VaultFile::from_bytes(&bytes).map_err(|e| e.to_string())?;
    let dest = vault_path(&app)?;
    backup_current_vault(&app, "pre-import", false)?;
    write_atomic(&dest, &bytes)?;
    *guard = None;
    Ok(true)
}

/// Raw encrypted vault text for GitHub sync (ciphertext only), or None
/// if no vault exists yet. Validated before handing it to the frontend.
#[tauri::command]
fn get_vault_text(app: AppHandle) -> Result<Option<String>, String> {
    let path = vault_path(&app)?;
    if !path.exists() {
        return Ok(None);
    }
    let meta = fs::metadata(&path).map_err(|e| e.to_string())?;
    if meta.len() > MAX_IMPORT_BYTES {
        return Err("vault file is too large".into());
    }
    let bytes = fs::read(&path).map_err(|e| e.to_string())?;
    VaultFile::from_bytes(&bytes).map_err(|e| e.to_string())?;
    String::from_utf8(bytes).map(Some).map_err(|e| e.to_string())
}

/// Replace the local vault with downloaded encrypted vault text (sync
/// pull): validate first, keep the previous vault as a local backup
/// copy, then lock so the new vault is opened with its own password.
#[tauri::command]
fn replace_vault_text(
    app: AppHandle,
    state: State<AppState>,
    text: String,
    protected_backup: bool,
    backup_label: String,
) -> Result<(), String> {
    if text.len() as u64 > MAX_IMPORT_BYTES {
        return Err("downloaded vault is too large".into());
    }
    // Hold the session lock for the whole replace, as in import_backup.
    let mut guard = state.session.lock().unwrap();
    VaultFile::from_bytes(text.as_bytes()).map_err(|e| e.to_string())?;
    let dest = vault_path(&app)?;
    backup_current_vault(&app, &backup_label, protected_backup)?;
    write_atomic(&dest, text.as_bytes())?;
    *guard = None;
    Ok(())
}

/// Restore the newest local backup. Locks the session.
#[tauri::command]
fn restore_previous_vault(
    app: AppHandle,
    state: State<AppState>,
) -> Result<(), String> {
    let backups = list_backups(&app)?;
    let newest = backups
        .first()
        .ok_or("No previous local vault backup found on this device.")?;
    restore_vault_backup(app, state, newest.id.clone())
}

fn draft_path(app: &AppHandle) -> Result<PathBuf, String> {
    Ok(vault_path(app)?.with_file_name("draft.evault.json"))
}

#[tauri::command]
fn save_encrypted_draft(
    app: AppHandle,
    state: State<AppState>,
    draft_json: String,
) -> Result<(), String> {
    let guard = state.session.lock().unwrap();
    let session = guard.as_ref().ok_or("Vault is locked.")?;
    let ciphertext = session
        .vault
        .encrypt_draft(&draft_json)
        .map_err(|e| e.to_string())?;
    write_atomic(&draft_path(&app)?, ciphertext.as_bytes())
}

#[tauri::command]
fn load_encrypted_draft(
    app: AppHandle,
    state: State<AppState>,
) -> Result<Option<String>, String> {
    let guard = state.session.lock().unwrap();
    let session = guard.as_ref().ok_or("Vault is locked.")?;
    let path = draft_path(&app)?;
    if !path.exists() {
        return Ok(None);
    }
    let text = fs::read_to_string(&path).map_err(|e| e.to_string())?;
    match session.vault.decrypt_draft(&text) {
        Ok(draft) => Ok(Some(draft)),
        Err(_) => {
            let _ = fs::remove_file(&path);
            Ok(None)
        }
    }
}

#[tauri::command]
fn clear_encrypted_draft(app: AppHandle) -> Result<(), String> {
    let path = draft_path(&app)?;
    if path.exists() {
        fs::remove_file(&path).map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// Save downloaded encrypted vault text as a backup file at a
/// user-chosen path, without replacing the local vault (conflict
/// resolution "download remote as backup").
#[tauri::command]
async fn save_vault_backup_text(
    app: AppHandle,
    suggested_name: String,
    text: String,
) -> Result<bool, String> {
    if text.len() as u64 > MAX_IMPORT_BYTES {
        return Err("downloaded vault is too large".into());
    }
    VaultFile::from_bytes(text.as_bytes()).map_err(|e| e.to_string())?;
    let Some(dest) = pick_save_path(&app, &suggested_name, true)? else {
        return Ok(false);
    };
    write_atomic(&dest, text.as_bytes())?;
    Ok(true)
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_clipboard_manager::init())
        .manage(AppState::default())
        .invoke_handler(tauri::generate_handler![
            vault_exists,
            create_vault,
            unlock,
            unlock_recovery,
            lock,
            is_unlocked,
            list_items,
            save_item,
            delete_item,
            upload_file,
            replace_file,
            get_file_data,
            download_file,
            change_password,
            regenerate_recovery_key,
            generate,
            export_backup,
            import_backup,
            get_vault_text,
            replace_vault_text,
            restore_previous_vault,
            list_vault_backups,
            restore_vault_backup,
            delete_vault_backup,
            save_encrypted_draft,
            load_encrypted_draft,
            clear_encrypted_draft,
            save_vault_backup_text
        ])
        .run(tauri::generate_context!())
        .expect("error while running MyVault");
}

#[cfg(test)]
mod tests {
    use super::safe_file_name;

    #[test]
    fn safe_file_name_strips_paths() {
        assert_eq!(safe_file_name("../../etc/passwd"), "passwd");
        assert_eq!(safe_file_name("C:\\Users\\x\\vault.json"), "vault.json");
        assert_eq!(safe_file_name(".."), "file");
        assert_eq!(safe_file_name("a<b>c.txt"), "a_b_c.txt");
        assert_eq!(safe_file_name("normal name.pdf"), "normal name.pdf");
    }
}
