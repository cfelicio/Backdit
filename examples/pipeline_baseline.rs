//! Release-mode measurement of the current pipeline, without daemon/user state.
//! Usage: cargo run --locked --release --example pipeline_baseline -- 3 [input_mib]
use backdit::{storage::OwnedShardStore, vault, workers::WorkerSet};
use rand::{Rng, SeedableRng, rngs::StdRng};
use std::{hint::black_box, time::Instant};
use tokio_util::sync::CancellationToken;

fn median(samples: &mut [f64]) -> f64 {
    samples.sort_by(f64::total_cmp);
    samples[samples.len() / 2]
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let repetitions: usize = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "3".into())
        .parse()?;
    if !(1..=100).contains(&repetitions) {
        return Err("repetitions must be in 1..=100".into());
    }
    // Isolate candidates in separate processes when measuring peak resident memory.
    let candidate: Option<usize> = std::env::args().nth(2).map(|v| v.parse()).transpose()?;
    if candidate.is_some_and(|v| ![1, 16, 32, 64].contains(&v)) {
        return Err("input_mib must be 1, 16, 32 or 64".into());
    }
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let mut rng = StdRng::seed_from_u64(0x53594d42494f4e);
    let mut key = [0; 32];
    let mut nonce = [0; 24];
    rng.fill_bytes(&mut key);
    rng.fill_bytes(&mut nonce);
    let warm_ctx = vault::StripeContext {
        owner_account_id: [1u8; 32],
        object_id: [2u8; 16],
        version_id: [3u8; 16],
        chunk_index: u32::MAX,
    };
    // Warm caches and Rayon before collecting timings.
    black_box(vault::process_chunk(
        &vec![0; 1024 * 1024],
        &key,
        &nonce,
        &warm_ctx,
    )?);
    println!(
        "input_mib,dataset,samples,source_bytes,shard_bytes,encode_ms,restore_8_ms,disk_put_14_ms,disk_get_8_ms"
    );
    let mut chunk_index = 0;
    for input_mib in [1, 16, 32, 64] {
        if candidate.is_some_and(|v| v != input_mib) {
            continue;
        }
        for dataset in ["compressible", "incompressible"] {
            let mut input = vec![0; input_mib * 1024 * 1024];
            if dataset == "incompressible" {
                rng.fill_bytes(&mut input);
            } else {
                let pattern = b"Backdit deterministic synthetic backup data.\n";
                for (i, byte) in input.iter_mut().enumerate() {
                    *byte = pattern[i % pattern.len()];
                }
            }
            let mut enc = Vec::new();
            let mut restore = Vec::new();
            let mut writes = Vec::new();
            let mut reads = Vec::new();
            let mut shard_bytes = 0;
            for _ in 0..repetitions {
                let ctx = vault::StripeContext {
                    owner_account_id: [1u8; 32],
                    object_id: [2u8; 16],
                    version_id: [3u8; 16],
                    chunk_index,
                };
                let start = Instant::now();
                let (manifest, shards) =
                    vault::process_chunk(black_box(&input), &key, &nonce, &ctx)?;
                enc.push(start.elapsed().as_secs_f64() * 1000.0);
                chunk_index += 1;
                shard_bytes = shards.iter().map(|s| s.data.len()).sum::<usize>();
                // Each repetition uses a fresh disposable store and distinct ciphertext.
                let directory = tempfile::tempdir()?;
                // Disk columns measure the owned cache from Phase3 onward;
                // historical Phase0 host-encryption timings remain in BASELINE.md.
                let store = rt.block_on(OwnedShardStore::open(
                    directory.path().to_path_buf(),
                    WorkerSet::new(CancellationToken::new()),
                ))?;
                let start = Instant::now();
                rt.block_on(async {
                    for (shard, hash) in shards.iter().zip(&manifest.shard_hashes) {
                        store.put(hash, &shard.data).await?;
                    }
                    Ok::<_, std::io::Error>(())
                })?;
                writes.push(start.elapsed().as_secs_f64() * 1000.0);
                let start = Instant::now();
                let available = rt.block_on(async {
                    let mut available = vec![None; shards.len()];
                    // Mixed data/parity pieces exercise six missing pieces, including data.
                    for i in [0, 2, 4, 6, 8, 9, 10, 11] {
                        let data =
                            store.get(&manifest.shard_hashes[i]).await?.ok_or_else(|| {
                                std::io::Error::new(
                                    std::io::ErrorKind::NotFound,
                                    "benchmark shard missing",
                                )
                            })?;
                        available[i] = Some(vault::Shard {
                            data,
                            chunk_index: shards[i].chunk_index,
                            shard_index: shards[i].shard_index,
                        });
                    }
                    Ok::<_, std::io::Error>(available)
                })?;
                reads.push(start.elapsed().as_secs_f64() * 1000.0);
                let start = Instant::now();
                let recovered =
                    vault::reconstruct_chunk(black_box(&available), &manifest, &key, &nonce, &ctx)?;
                restore.push(start.elapsed().as_secs_f64() * 1000.0);
                if recovered != input {
                    return Err("pipeline roundtrip verification failed".into());
                }
            }
            println!(
                "{input_mib},{dataset},{repetitions},{},{shard_bytes},{:.3},{:.3},{:.3},{:.3}",
                input.len(),
                median(&mut enc),
                median(&mut restore),
                median(&mut writes),
                median(&mut reads)
            );
        }
    }
    Ok(())
}
