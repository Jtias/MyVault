//! Interop check: `cargo run -p vault-core --example interop -- create <path> <password>`
//! or `... -- open <path> <password>` (prints item titles only).
use uuid::Uuid;
use vault_core::{Item, UnlockedVault, VaultFile};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args[1].as_str() {
        "create" => {
            let (mut vault, _f, recovery) = UnlockedVault::create(&args[3]).unwrap();
            vault.upsert(Item::Note {
                id: Uuid::new_v4(),
                title: "From Rust".into(),
                body: "dummy".into(),
                doc: None,
                body_text: "dummy".into(),
                tags: vec![],
                attachment_ids: vec![],
                pin_lock: None,
                created_at: 1,
                updated_at: 1,
            });
            let bytes = vault.serialize().unwrap().to_bytes().unwrap();
            std::fs::write(&args[2], bytes).unwrap();
            println!("recovery={recovery}");
        }
        "open" => {
            let bytes = std::fs::read(&args[2]).unwrap();
            let file = VaultFile::from_bytes(&bytes).unwrap();
            let vault = UnlockedVault::unlock_with_password(&file, &args[3]).unwrap();
            for item in vault.items() {
                match item {
                    Item::Note { title, .. } | Item::Secret { title, .. } => {
                        println!("item={title}")
                    }
                    Item::File { name, size, .. } => {
                        println!("file={name} size={size}")
                    }
                }
            }
        }
        _ => panic!("usage: interop create|open <path> <password>"),
    }
}
