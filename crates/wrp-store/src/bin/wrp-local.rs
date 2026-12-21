//! Operator-only local command. This executable exposes no network service.
use std::io::{self, Read};
use wrp_core::{IdentityId, Intent, ItemName};
use wrp_store::Journal;

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args.len() == 1 && args[0] == "--help" {
        println!("wrp-local DATABASE revision\nwrp-local DATABASE apply < intent.json\nwrp-local DATABASE position ITEM IDENTITY_HEX\nLocal operator tool. No authentication, network service or consensus is provided.");
        return Ok(());
    }
    if args.len() < 2 {
        return Err("expected DATABASE and a command, use --help".into());
    }
    let command = args[1].to_str().ok_or("invalid command encoding")?;
    // Validate arguments and input before creating or opening a database.
    let intent = match (command, args.len()) {
        ("apply", 2) => {
            let mut bytes = Vec::new();
            io::stdin().take(8193).read_to_end(&mut bytes)?;
            if bytes.len() > 8192 {
                return Err("intent exceeds 8192 bytes".into());
            }
            Some(serde_json::from_slice::<Intent>(&bytes)?)
        }
        ("revision", 2) | ("position", 4) => None,
        _ => return Err("invalid command or argument count".into()),
    };
    let position = if command == "position" {
        let name = ItemName::new(args[2].to_str().ok_or("invalid item encoding")?)?;
        let hex = args[3].to_str().ok_or("invalid identity encoding")?;
        if hex.len() != 64 || !hex.is_ascii() {
            return Err("identity must be 64 hexadecimal ASCII characters".into());
        }
        let mut id = [0_u8; 32];
        for (index, byte) in id.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&hex[index * 2..index * 2 + 2], 16)?;
        }
        Some((name, IdentityId(id)))
    } else {
        None
    };
    let mut journal = Journal::open(&args[0])?;
    if let Some(intent) = intent {
        println!("{}", serde_json::to_string(&journal.apply(intent)?)?);
    } else if let Some((item, identity)) = position {
        let state = journal.snapshot()?;
        println!(
            "{}",
            serde_json::json!({"revision":state.revision(),"position":state.position(&item,identity)})
        );
    } else {
        println!(
            "{}",
            serde_json::json!({"revision":journal.snapshot()?.revision()})
        );
    }
    Ok(())
}

fn main() {
    if let Err(error) = run() {
        eprintln!("{}", serde_json::json!({"error":error.to_string()}));
        std::process::exit(1);
    }
}
