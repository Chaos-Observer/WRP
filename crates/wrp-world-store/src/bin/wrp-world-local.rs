//! Local operator command for the Helios profile. It listens on no socket and
//! performs no identity authentication or peer coordination.
use std::io::{self, Read};
use wrp_world::Intent;
use wrp_world_store::WorldJournal;

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args.len() == 1 && args[0] == "--help" {
        println!("wrp-world-local DATABASE status\nwrp-world-local DATABASE tick\nwrp-world-local DATABASE apply < intent.json\nwrp-world-local DATABASE migrate-schema-2\nOperator-local Helios simulator. No listener, authentication or network replication.");
        return Ok(());
    }
    if args.len() != 2 {
        return Err("expected DATABASE and status, tick, apply or migrate-schema-2".into());
    }
    let command = args[1].to_str().ok_or("invalid command encoding")?;
    if command == "migrate-schema-2" {
        WorldJournal::migrate_schema_2(&args[0])?;
        println!("{}", serde_json::json!({"migrated":true,"schema":3}));
        return Ok(());
    }
    let intent = if command == "apply" {
        let mut bytes = Vec::new();
        io::stdin().take(8193).read_to_end(&mut bytes)?;
        if bytes.len() > 8192 {
            return Err("intent exceeds 8192 bytes".into());
        }
        Some(serde_json::from_slice::<Intent>(&bytes)?)
    } else if command == "status" || command == "tick" {
        None
    } else {
        return Err("unknown command".into());
    };
    let mut journal = WorldJournal::open(&args[0])?;
    if let Some(intent) = intent {
        println!("{}", serde_json::to_string(&journal.apply(intent)?)?);
    } else if command == "tick" {
        println!("{}", serde_json::json!({"tick":journal.advance_tick()?}));
    } else {
        let world = journal.snapshot()?;
        println!(
            "{}",
            serde_json::json!({"profile":wrp_world::PROFILE,"revision":world.revision(),"tick":world.tick(),"beacon":world.beacon()})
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
