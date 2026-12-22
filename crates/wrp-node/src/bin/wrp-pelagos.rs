//! Independent offline generator and replay client. No network or path input.
use std::io::Read;
use wrp_protocol::content::Manifest;
use wrp_world::pelagos::{generate, Intent, Survey};
const USAGE: &str = "wrp-pelagos generate|replay SEED
SEED is a canonical unsigned 32-bit decimal. Replay reads a JSON survey or intent array from stdin (8192 bytes maximum).";

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args.len() == 1 && matches!(args[0].as_str(), "-h" | "--help") {
        println!("{USAGE}");
        return Ok(());
    }
    if args.len() != 2 {
        return Err(USAGE.into());
    }
    let seed = args[1].parse::<u32>()?;
    if seed.to_string() != args[1] {
        return Err("expected canonical decimal u32 seed".into());
    }
    let scene = serde_json::to_string(&generate(seed))?;
    let manifest = Manifest::scene(
        format!("pelagos-v1-{seed}"),
        "Apache-2.0".into(),
        scene.as_bytes(),
    )?;
    let digest: String = manifest
        .digest()?
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    match args[0].as_str() {
        "generate" => println!(
            "{}",
            serde_json::json!({"manifest":manifest,"scene_json":scene,"digest":digest})
        ),
        "replay" => {
            let mut raw = Vec::new();
            std::io::stdin().take(8193).read_to_end(&mut raw)?;
            if raw.len() > 8192 {
                return Err("replay byte budget".into());
            }
            #[derive(serde::Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Record {
                profile: String,
                seed: u32,
                history: Vec<Intent>,
            }
            let shape: serde_json::Value = serde_json::from_slice(&raw)?;
            let events = if shape.is_object() {
                &shape["history"]
            } else {
                &shape
            };
            if !events
                .as_array()
                .is_some_and(|items| items.iter().all(serde_json::Value::is_object))
            {
                return Err("expected intent objects".into());
            }
            let history: Vec<Intent> = if shape.is_object() {
                let record: Record = serde_json::from_slice(&raw)?;
                if record.profile != wrp_world::pelagos::PROFILE || record.seed != seed {
                    return Err("wrong profile or seed".into());
                }
                record.history
            } else {
                serde_json::from_slice(&raw)?
            };
            let state = Survey::restore(seed, &history)
                .map_err(|e| format!("invalid survey history {e:?}"))?;
            println!(
                "{}",
                serde_json::json!({"digest":digest,"revision":state.history().len(),"history":state.history()})
            );
        }
        _ => return Err("unknown command".into()),
    }
    Ok(())
}
