use std::fs;
use std::path::PathBuf;
use std::sync::Mutex;

use tauri::{AppHandle, Manager, State};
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

fn persist(app: &AppHandle, vault: &UnlockedVault) -> Result<(), String> {
    let file = vault.serialize().map_err(|e| e.to_string())?;
    let bytes = file.to_bytes().map_err(|e| e.to_string())?;
    write_atomic(&vault_path(app)?, &bytes)
}

fn read_vault_file(app: &AppHandle) -> Result<VaultFile, String> {
    let path = vault_path(app)?;
    let bytes = fs::read(&path).map_err(|e| e.to_string())?;
    VaultFile::from_bytes(&bytes).map_err(|e| e.to_string())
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
    *state.session.lock().unwrap() = Some(Session { vault });
    Ok(recovery)
}

#[tauri::command]
fn unlock(app: AppHandle, state: State<AppState>, password: String) -> Result<(), String> {
    let file = read_vault_file(&app)?;
    let vault = UnlockedVault::unlock_with_password(&file, &password).map_err(|e| e.to_string())?;
    *state.session.lock().unwrap() = Some(Session { vault });
    Ok(())
}

#[tauri::command]
fn unlock_recovery(
    app: AppHandle,
    state: State<AppState>,
    recovery_key: String,
) -> Result<(), String> {
    let file = read_vault_file(&app)?;
    let vault =
        UnlockedVault::unlock_with_recovery_key(&file, &recovery_key).map_err(|e| e.to_string())?;
    *state.session.lock().unwrap() = Some(Session { vault });
    Ok(())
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
    persist(&app, &session.vault)?;
    Ok(session.vault.items().to_vec())
}

#[tauri::command]
fn delete_item(app: AppHandle, state: State<AppState>, id: Uuid) -> Result<Vec<Item>, String> {
    let mut guard = state.session.lock().unwrap();
    let session = guard.as_mut().ok_or("Vault is locked.")?;
    session.vault.delete(id).map_err(|e| e.to_string())?;
    persist(&app, &session.vault)?;
    Ok(session.vault.items().to_vec())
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
    persist(&app, &session.vault)?;
    Ok(session.vault.items().to_vec())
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
    persist(&app, &session.vault)?;
    Ok(session.vault.items().to_vec())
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

/// Decrypt a file and write the plaintext only to `dest`, the path the
/// user chose in the save dialog.
#[tauri::command]
fn download_file(state: State<AppState>, id: Uuid, dest: String) -> Result<(), String> {
    let data = {
        let guard = state.session.lock().unwrap();
        let session = guard.as_ref().ok_or("Vault is locked.")?;
        session.vault.file_data(id).map_err(|e| e.to_string())?
    };
    write_atomic(&PathBuf::from(dest), &data)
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
    persist(&app, &session.vault)
}

#[tauri::command]
fn generate(length: usize, symbols: bool) -> String {
    generate_password(length.clamp(8, 128), symbols)
}

/// Copy the (already encrypted) vault file to a user-chosen backup path.
#[tauri::command]
fn export_backup(app: AppHandle, state: State<AppState>, dest: String) -> Result<(), String> {
    if state.session.lock().unwrap().is_none() {
        return Err("Vault is locked.".into());
    }
    let src = vault_path(&app)?;
    let bytes = fs::read(&src).map_err(|e| e.to_string())?;
    // Validate before exporting so we never hand back a corrupt backup.
    VaultFile::from_bytes(&bytes).map_err(|e| e.to_string())?;
    write_atomic(&PathBuf::from(dest), &bytes)
}

/// Replace the local vault with an imported encrypted backup, then lock.
/// The imported file is validated as a vault file first; unlocking still
/// requires its master password / recovery key.
#[tauri::command]
fn import_backup(app: AppHandle, state: State<AppState>, src: String) -> Result<(), String> {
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
    // Keep the previous vault next to the new one so a bad import is
    // recoverable instead of destructive.
    if dest.exists() {
        let previous = dest.with_extension("previous.evault.json");
        if let Ok(old) = fs::read(&dest) {
            let _ = write_atomic(&previous, &old);
        }
    }
    write_atomic(&dest, &bytes)?;
    *guard = None;
    Ok(())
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
) -> Result<(), String> {
    if text.len() as u64 > MAX_IMPORT_BYTES {
        return Err("downloaded vault is too large".into());
    }
    // Hold the session lock for the whole replace, as in import_backup.
    let mut guard = state.session.lock().unwrap();
    VaultFile::from_bytes(text.as_bytes()).map_err(|e| e.to_string())?;
    let dest = vault_path(&app)?;
    if dest.exists() {
        let previous = dest.with_extension("previous.evault.json");
        if let Ok(old) = fs::read(&dest) {
            let _ = write_atomic(&previous, &old);
        }
    }
    write_atomic(&dest, text.as_bytes())?;
    *guard = None;
    Ok(())
}

/// Swap the current vault with the previous-vault backup kept before
/// the last pull/import/replace (e.g. the losing local version of a
/// most-recent-wins sync resolution). The current vault becomes the
/// new previous backup, so restoring is reversible. Locks the session.
#[tauri::command]
fn restore_previous_vault(
    app: AppHandle,
    state: State<AppState>,
) -> Result<(), String> {
    let mut guard = state.session.lock().unwrap();
    let dest = vault_path(&app)?;
    let previous = dest.with_extension("previous.evault.json");
    if !previous.exists() {
        return Err("No previous local vault backup found on this device.".into());
    }
    let previous_bytes = fs::read(&previous).map_err(|e| e.to_string())?;
    if previous_bytes.len() as u64 > MAX_IMPORT_BYTES {
        return Err("previous vault backup is too large".into());
    }
    VaultFile::from_bytes(&previous_bytes).map_err(|e| e.to_string())?;
    let current_bytes = if dest.exists() {
        Some(fs::read(&dest).map_err(|e| e.to_string())?)
    } else {
        None
    };
    write_atomic(&dest, &previous_bytes)?;
    if let Some(current) = current_bytes {
        let _ = write_atomic(&previous, &current);
    }
    *guard = None;
    Ok(())
}

/// Save downloaded encrypted vault text as a backup file at a
/// user-chosen path, without replacing the local vault (conflict
/// resolution "download remote as backup").
#[tauri::command]
fn save_vault_backup_text(dest: String, text: String) -> Result<(), String> {
    if text.len() as u64 > MAX_IMPORT_BYTES {
        return Err("downloaded vault is too large".into());
    }
    VaultFile::from_bytes(text.as_bytes()).map_err(|e| e.to_string())?;
    write_atomic(&PathBuf::from(dest), text.as_bytes())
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
            generate,
            export_backup,
            import_backup,
            get_vault_text,
            replace_vault_text,
            restore_previous_vault,
            save_vault_backup_text
        ])
        .run(tauri::generate_context!())
        .expect("error while running MyVault");
}
