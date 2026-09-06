//! Run: `cargo run -p nostro2-relay --example illuminodes_health`

const RELAY: &str = "wss://relay.illuminodes.com";

struct HealthProbe {
    url: &'static str,
}

impl HealthProbe {
    fn new(url: &'static str) -> Self {
        Self { url }
    }

    async fn run(&self) -> Result<(), Box<dyn std::error::Error>> {
        use nostro2::NostrRelayEvent;
        use std::time::{Duration, Instant};

        let started = Instant::now();
        println!("connecting: {}", self.url);

        let mut relay = nostro2_relay::NostrRelay::new(self.url).await?;
        let connected_in = started.elapsed();
        println!("connected in {connected_in:?}");

        let subscription = nostro2::NostrSubscription {
            kinds: Some(vec![1].into_iter().collect()),
            limit: Some(5),
            ..Default::default()
        };
        relay.send(subscription)?;
        println!("subscription sent, awaiting events");

        let deadline = Instant::now() + Duration::from_secs(15);
        let mut notes = 0_u32;
        let mut eose = false;
        let mut first_note_at = None;

        while Instant::now() < deadline {
            let remaining = deadline.saturating_duration_since(Instant::now());
            match tokio::time::timeout(remaining, relay.recv()).await {
                Ok(Some(NostrRelayEvent::NewNote(_, _, note))) => {
                    notes += 1;
                    first_note_at.get_or_insert_with(|| started.elapsed());
                    let content = note.content.chars().take(50).collect::<String>();
                    println!("  note {notes}: kind={} \"{content}\"", note.kind);
                }
                Ok(Some(NostrRelayEvent::EndOfSubscription(_, _))) => {
                    eose = true;
                    println!("  EOSE received");
                    break;
                }
                Ok(Some(NostrRelayEvent::Notice(_, msg))) => println!("  NOTICE: {msg}"),
                Ok(Some(other)) => println!("  {other:?}"),
                Ok(None) => {
                    println!("  stream closed by relay");
                    break;
                }
                Err(_) => break,
            }
        }

        println!("---");
        println!("connect latency: {connected_in:?}");
        println!("first note after: {first_note_at:?}");
        println!("notes: {notes}");
        println!("eose: {eose}");

        if notes > 0 || eose {
            println!("RESULT: HEALTHY");
            Ok(())
        } else {
            println!("RESULT: DEGRADED (connected but served no data)");
            Err("no notes and no EOSE".into())
        }
    }
}

#[tokio::main]
async fn main() {
    if let Err(e) = HealthProbe::new(RELAY).run().await {
        eprintln!("RESULT: UNHEALTHY: {e}");
        std::process::exit(1);
    }
}
