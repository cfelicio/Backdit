//! Nonsecret diagnostic for the protected-memory policy on the current host.
//! No configuration/identity is loaded and no filesystem artifact is written.
use backdit::storage::memory::LockedBuffer;
fn main() {
    for size in [
        32,
        64 * 1024,
        1024 * 1024,
        16 * 1024 * 1024,
        64 * 1024 * 1024,
    ] {
        match LockedBuffer::new(size) {
            Ok(mut buffer) => {
                buffer.as_mut_slice().fill(0xa5); // Synthetic, nonsecret marker.
                println!("size={size} locked=true");
            }
            Err(error) => println!(
                "size={size} locked=false kind={:?} os={:?}",
                error.kind(),
                error.raw_os_error()
            ),
        }
    }
    let mut held = Vec::new();
    for _ in 0..128 {
        match LockedBuffer::new(32) {
            Ok(buffer) => held.push(buffer),
            Err(error) => {
                println!(
                    "challenge_slots={} kind={:?} os={:?}",
                    held.len(),
                    error.kind(),
                    error.raw_os_error()
                );
                return;
            }
        }
    }
    println!("challenge_slots={}", held.len());
    drop(held);
    let first = match LockedBuffer::new(64 * 1024 * 1024) {
        Ok(buffer) => buffer,
        Err(error) => {
            println!("budget_probe_unavailable kind={:?}", error.kind());
            return;
        }
    };
    let second = match LockedBuffer::new(64 * 1024 * 1024) {
        Ok(buffer) => buffer,
        Err(error) => {
            println!("budget_probe_unavailable kind={:?}", error.kind());
            return;
        }
    };
    match LockedBuffer::new(1) {
        Ok(_) => panic!("Protected memory budget was exceeded"),
        Err(error) => println!("budget_exhaustion kind={:?}", error.kind()),
    }
    drop(first);
    assert!(
        LockedBuffer::new(32).is_ok(),
        "released reservation must be reusable"
    );
    drop(second);
    println!("budget_release_reusable=true");
}
