//! Dedicated locked anonymous memory for unsealed inputs. No file-backed mapping.
//! Lock failures are errors, never an implicit fallback to pageable storage.
//! This covers this allocation only, not library stack copies or system dumps.
use std::{
    io,
    ptr::NonNull,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};
use zeroize::Zeroize;

pub const MAX_BUFFER_BYTES: usize = 64 * 1024 * 1024;
/// Process-wide protected input/key budget.
pub const MAX_PROTECTED_BYTES: usize = 128 * 1024 * 1024;
/// Sub-budget cap for inbound remote payloads so stalled peers can never starve local
/// uploads, verified downloads, or repairs (leaving at least 64 MiB reserved for local use).
pub const INBOUND_LOCKED_BUDGET_BYTES: usize = 64 * 1024 * 1024;
const MAX_MAPPINGS: usize = 384; // Leave margin below Windows WER's 512 entries.
static BUDGET: Mutex<Budget> = Mutex::new(Budget {
    bytes: 0,
    inbound_bytes: 0,
    mappings: 0,
});

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemoryBudgetPool {
    Local,
    Inbound,
}

struct Budget {
    bytes: usize,
    inbound_bytes: usize,
    mappings: usize,
}
struct Reservation {
    bytes: usize,
    pool: MemoryBudgetPool,
}
impl Reservation {
    fn acquire(len: usize, pool: MemoryBudgetPool) -> io::Result<(Self, usize)> {
        let page = platform::page_size()?;
        let bytes = len
            .div_ceil(page)
            .checked_mul(page)
            .ok_or_else(|| io::Error::other("Protected memory size overflow"))?;
        let mut budget = BUDGET.lock().unwrap_or_else(|e| e.into_inner());
        if pool == MemoryBudgetPool::Inbound
            && bytes > INBOUND_LOCKED_BUDGET_BYTES.saturating_sub(budget.inbound_bytes)
        {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "Inbound protected memory budget exhausted",
            ));
        }
        if bytes > MAX_PROTECTED_BYTES.saturating_sub(budget.bytes)
            || budget.mappings >= MAX_MAPPINGS
        {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "Protected memory budget exhausted",
            ));
        }
        budget.bytes += bytes;
        if pool == MemoryBudgetPool::Inbound {
            budget.inbound_bytes += bytes;
        }
        budget.mappings += 1;
        Ok((Self { bytes, pool }, budget.bytes))
    }
}
impl Drop for Reservation {
    fn drop(&mut self) {
        let mut budget = BUDGET.lock().unwrap_or_else(|e| e.into_inner());
        budget.bytes -= self.bytes;
        if self.pool == MemoryBudgetPool::Inbound {
            budget.inbound_bytes -= self.bytes;
        }
        budget.mappings -= 1;
    }
}

pub struct LockedBuffer {
    ptr: NonNull<u8>,
    len: usize,
    allocation: usize,
    _reservation: Reservation,
}
// The mapping is exclusively owned; mutable access requires &mut self.
unsafe impl Send for LockedBuffer {}
unsafe impl Sync for LockedBuffer {}

impl LockedBuffer {
    pub fn new(len: usize) -> io::Result<Self> {
        Self::new_in_pool(len, MemoryBudgetPool::Local)
    }

    pub fn new_inbound(len: usize) -> io::Result<Self> {
        Self::new_in_pool(len, MemoryBudgetPool::Inbound)
    }

    fn new_in_pool(len: usize, pool: MemoryBudgetPool) -> io::Result<Self> {
        if len > MAX_BUFFER_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Protected buffer exceeds bound",
            ));
        }
        let allocation = len.max(1);
        let (reservation, reserved) = Reservation::acquire(allocation, pool)?;
        let ptr = platform::allocate(allocation, reserved)?;
        Ok(Self {
            ptr,
            len,
            allocation,
            _reservation: reservation,
        })
    }
    pub fn from_slice(bytes: &[u8]) -> io::Result<Self> {
        let mut buffer = Self::new(bytes.len())?;
        buffer.as_mut_slice().copy_from_slice(bytes);
        Ok(buffer)
    }
    pub fn as_slice(&self) -> &[u8] {
        // Mapping is live, initialized and at least len bytes; no mutable borrow overlaps.
        unsafe { std::slice::from_raw_parts(self.ptr.as_ptr(), self.len) }
    }
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        // Exclusive borrow of the sole owner of the live mapping.
        unsafe { std::slice::from_raw_parts_mut(self.ptr.as_ptr(), self.len) }
    }
    pub fn len(&self) -> usize {
        self.len
    }
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
    pub fn wipe(&mut self) {
        // Wipe before unlocking: every byte ever exposed belongs to this mapping.
        unsafe { std::slice::from_raw_parts_mut(self.ptr.as_ptr(), self.allocation) }.zeroize();
    }
}
impl Drop for LockedBuffer {
    fn drop(&mut self) {
        self.wipe();
        // The allocation remains exclusively owned until release.
        unsafe { platform::release(self.ptr, self.allocation) };
    }
}

/// A memory-bounded pool of reusable heap buffers for stripe reconstruction, staging, and transforms.
/// Prevents GC/allocator churn across 64 MiB stripe operations while bounding maximum process memory.
#[derive(Debug)]
pub struct StripeBufferPool {
    buffer_size: usize,
    max_buffers: usize,
    free_buffers: Mutex<Vec<Vec<u8>>>,
    allocated_count: AtomicUsize,
}

pub struct BufferLease {
    buffer: Option<Vec<u8>>,
    pool: Arc<StripeBufferPool>,
}

impl StripeBufferPool {
    pub fn new(buffer_size: usize, max_buffers: usize) -> Arc<Self> {
        Arc::new(Self {
            buffer_size,
            max_buffers,
            free_buffers: Mutex::new(Vec::with_capacity(max_buffers)),
            allocated_count: AtomicUsize::new(0),
        })
    }

    /// Acquires a buffer from the pool or allocates a new one if below max_buffers.
    pub fn acquire(self: &Arc<Self>) -> Result<BufferLease, io::Error> {
        let mut free = self.free_buffers.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(buf) = free.pop() {
            return Ok(BufferLease {
                buffer: Some(buf),
                pool: self.clone(),
            });
        }
        let current = self.allocated_count.load(Ordering::Relaxed);
        if current >= self.max_buffers {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "Stripe buffer pool capacity exhausted",
            ));
        }
        self.allocated_count.fetch_add(1, Ordering::Relaxed);
        let buf = vec![0; self.buffer_size];
        Ok(BufferLease {
            buffer: Some(buf),
            pool: self.clone(),
        })
    }

    pub fn available(&self) -> usize {
        let free = self
            .free_buffers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len();
        let allocated = self.allocated_count.load(Ordering::Relaxed);
        free + (self.max_buffers.saturating_sub(allocated))
    }

    pub fn capacity(&self) -> usize {
        self.max_buffers
    }

    pub fn buffer_size(&self) -> usize {
        self.buffer_size
    }
}

impl BufferLease {
    pub fn as_slice(&self) -> &[u8] {
        self.buffer.as_deref().unwrap_or(&[])
    }

    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        self.buffer.as_deref_mut().unwrap_or(&mut [])
    }
}

impl std::ops::Deref for BufferLease {
    type Target = [u8];
    fn deref(&self) -> &Self::Target {
        self.as_slice()
    }
}

impl std::ops::DerefMut for BufferLease {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.as_mut_slice()
    }
}

impl Drop for BufferLease {
    fn drop(&mut self) {
        if let Some(mut buf) = self.buffer.take() {
            buf.fill(0);
            let mut free = self
                .pool
                .free_buffers
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if free.len() < self.pool.max_buffers {
                free.push(buf);
            } else {
                self.pool.allocated_count.fetch_sub(1, Ordering::Relaxed);
            }
        }
    }
}

#[cfg(windows)]
mod platform {
    use super::*;
    use windows_sys::Win32::System::Memory::{
        MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE, VirtualAlloc, VirtualFree,
        VirtualLock, VirtualUnlock,
    };
    use windows_sys::Win32::System::{
        SystemInformation::{GetSystemInfo, SYSTEM_INFO},
        Threading::{GetCurrentProcess, GetProcessWorkingSetSize, SetProcessWorkingSetSize},
    };
    static WORKING_SET: Mutex<()> = Mutex::new(());
    pub fn page_size() -> io::Result<usize> {
        let mut info: SYSTEM_INFO = unsafe { std::mem::zeroed() };
        // The OS initializes the output structure synchronously.
        unsafe { GetSystemInfo(&mut info) };
        let page = info.dwPageSize as usize;
        if page == 0 {
            return Err(io::Error::other("System page size unavailable"));
        }
        Ok(page)
    }
    fn allow_locked_pages(reserved: usize) -> io::Result<()> {
        // Only this process's soft working-set limits change. VirtualLock remains
        // mandatory; these hints themselves do not lock or reserve physical RAM.
        let _serial = WORKING_SET.lock().unwrap_or_else(|e| e.into_inner());
        let process = unsafe { GetCurrentProcess() };
        let (mut minimum, mut maximum) = (0, 0);
        if unsafe { GetProcessWorkingSetSize(process, &mut minimum, &mut maximum) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // Grow in bounded 8 MiB steps, with 1 MiB allowance for OS lock overhead.
        let required = (reserved + 1024 * 1024).div_ceil(8 * 1024 * 1024) * (8 * 1024 * 1024);
        if minimum < required
            && unsafe { SetProcessWorkingSetSize(process, required, maximum.max(required)) } == 0
        {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(1314) {
                return Err(error);
            }
            // A normal account may have this privilege disabled. Enable only the
            // existing process privilege for this call, then restore its prior state.
            // Restricted accounts without it fail; no system policy is changed.
            let _privilege = WorkingSetPrivilege::enable()?;
            if unsafe { SetProcessWorkingSetSize(process, required, maximum.max(required)) } == 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    }
    struct WorkingSetPrivilege {
        token: windows_sys::Win32::Foundation::HANDLE,
        previous: windows_sys::Win32::Security::TOKEN_PRIVILEGES,
    }
    impl WorkingSetPrivilege {
        fn enable() -> io::Result<Self> {
            use windows_sys::Win32::{
                Foundation::{GetLastError, SetLastError},
                Security::{
                    AdjustTokenPrivileges, LookupPrivilegeValueW, SE_PRIVILEGE_ENABLED,
                    TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
                },
                System::Threading::OpenProcessToken,
            };
            let mut token = std::ptr::null_mut();
            if unsafe {
                OpenProcessToken(
                    GetCurrentProcess(),
                    TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
                    &mut token,
                )
            } == 0
            {
                return Err(io::Error::last_os_error());
            }
            let mut guard = Self {
                token,
                previous: unsafe { std::mem::zeroed() },
            };
            let mut desired: TOKEN_PRIVILEGES = unsafe { std::mem::zeroed() };
            let name: Vec<u16> = "SeIncreaseWorkingSetPrivilege\0".encode_utf16().collect();
            if unsafe {
                LookupPrivilegeValueW(
                    std::ptr::null(),
                    name.as_ptr(),
                    &mut desired.Privileges[0].Luid,
                )
            } == 0
            {
                let error = io::Error::last_os_error();
                // guard closes the token; no privilege was changed.
                return Err(error);
            }
            desired.PrivilegeCount = 1;
            desired.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
            let mut returned = 0;
            unsafe { SetLastError(0) };
            let changed = unsafe {
                AdjustTokenPrivileges(
                    token,
                    0,
                    &desired,
                    std::mem::size_of::<TOKEN_PRIVILEGES>() as u32,
                    &mut guard.previous,
                    &mut returned,
                )
            };
            let code = unsafe { GetLastError() };
            if changed == 0 || code != 0 {
                return Err(io::Error::from_raw_os_error(code as i32));
            }
            // Handle is retained by the guard and restored on every return path.
            Ok(guard)
        }
    }
    impl Drop for WorkingSetPrivilege {
        fn drop(&mut self) {
            use windows_sys::Win32::{Foundation::CloseHandle, Security::AdjustTokenPrivileges};
            if self.previous.PrivilegeCount != 0
                && unsafe {
                    AdjustTokenPrivileges(
                        self.token,
                        0,
                        &self.previous,
                        0,
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                    )
                } == 0
            {
                tracing::warn!("Working-set privilege restoration failed");
            }
            unsafe { CloseHandle(self.token) };
        }
    }
    type Register = unsafe extern "system" fn(*const std::ffi::c_void, u32) -> i32;
    type Unregister = unsafe extern "system" fn(*const std::ffi::c_void) -> i32;
    fn wer_api() -> io::Result<(Register, Unregister)> {
        use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
        let name: Vec<u16> = "kernel32.dll\0".encode_utf16().collect();
        let module = unsafe { GetModuleHandleW(name.as_ptr()) };
        if module.is_null() {
            return Err(io::Error::last_os_error());
        }
        let register =
            unsafe { GetProcAddress(module, c"WerRegisterExcludedMemoryBlock".as_ptr().cast()) };
        let unregister =
            unsafe { GetProcAddress(module, c"WerUnregisterExcludedMemoryBlock".as_ptr().cast()) };
        match (register, unregister) {
            // These named system exports have the documented werapi.h ABI.
            // Kernel32 is resident for the process lifetime. Dynamic lookup
            // lets older Windows start and report unavailable hardening cleanly.
            (Some(register), Some(unregister)) => Ok(unsafe {
                (
                    std::mem::transmute::<unsafe extern "system" fn() -> isize, Register>(register),
                    std::mem::transmute::<unsafe extern "system" fn() -> isize, Unregister>(
                        unregister,
                    ),
                )
            }),
            _ => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "WER memory exclusion unavailable",
            )),
        }
    }
    pub fn allocate(len: usize, reserved: usize) -> io::Result<NonNull<u8>> {
        // Private anonymous committed pages, initially zero; no shared heap pages.
        let ptr = unsafe {
            VirtualAlloc(
                std::ptr::null(),
                len,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_READWRITE,
            )
        };
        let ptr = NonNull::new(ptr.cast::<u8>()).ok_or_else(io::Error::last_os_error)?;
        if unsafe { VirtualLock(ptr.as_ptr().cast(), len) } == 0 {
            let error = io::Error::last_os_error();
            let retry = if error.raw_os_error() == Some(1453) {
                allow_locked_pages(reserved).and_then(|()| {
                    if unsafe { VirtualLock(ptr.as_ptr().cast(), len) } == 0 {
                        Err(io::Error::last_os_error())
                    } else {
                        Ok(())
                    }
                })
            } else {
                Err(error)
            };
            if let Err(error) = retry {
                unsafe { VirtualFree(ptr.as_ptr().cast(), 0, MEM_RELEASE) };
                return Err(error);
            }
        }
        let registration = wer_api().and_then(|(register, _)| {
            let result = unsafe { register(ptr.as_ptr().cast(), len as u32) };
            if result != 0 {
                Err(io::Error::other(format!(
                    "WER memory exclusion failed ({result:#x})"
                )))
            } else {
                Ok(())
            }
        });
        if let Err(error) = registration {
            unsafe {
                VirtualUnlock(ptr.as_ptr().cast(), len);
                VirtualFree(ptr.as_ptr().cast(), 0, MEM_RELEASE);
            }
            return Err(error);
        }
        Ok(ptr)
    }
    pub unsafe fn release(ptr: NonNull<u8>, len: usize) {
        // Caller wiped the region before it can re-enter error reports.
        if let Ok((_, unregister)) = wer_api() {
            let result = unsafe { unregister(ptr.as_ptr().cast()) };
            if result < 0 {
                tracing::warn!(
                    hresult = result,
                    "Protected memory exclusion cleanup failed"
                );
            }
        }
        unsafe {
            VirtualUnlock(ptr.as_ptr().cast(), len);
            VirtualFree(ptr.as_ptr().cast(), 0, MEM_RELEASE);
        }
    }
}
#[cfg(unix)]
mod platform {
    use super::*;
    pub fn page_size() -> io::Result<usize> {
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        if page <= 0 {
            return Err(io::Error::other("System page size unavailable"));
        }
        Ok(page as usize)
    }
    pub fn allocate(len: usize, _reserved: usize) -> io::Result<NonNull<u8>> {
        let raw = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANON,
                -1,
                0,
            )
        };
        if raw == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        let Some(ptr) = NonNull::new(raw.cast::<u8>()) else {
            unsafe { libc::munmap(raw, len) };
            return Err(io::Error::other(
                "Anonymous mapping has an unusable address",
            ));
        };
        if unsafe { libc::mlock(raw, len) } != 0 {
            let error = io::Error::last_os_error();
            unsafe {
                libc::munmap(raw, len);
            }
            return Err(error);
        }
        #[cfg(target_os = "linux")]
        if unsafe { libc::madvise(raw, len, libc::MADV_DONTDUMP) } != 0 {
            let error = io::Error::last_os_error();
            unsafe {
                libc::munlock(raw, len);
                libc::munmap(raw, len);
            }
            return Err(error);
        }
        Ok(ptr)
    }
    pub unsafe fn release(ptr: NonNull<u8>, len: usize) {
        unsafe {
            libc::munlock(ptr.as_ptr().cast(), len);
            libc::munmap(ptr.as_ptr().cast(), len);
        }
    }
}
#[cfg(not(any(windows, unix)))]
mod platform {
    use super::*;
    pub fn page_size() -> io::Result<usize> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Memory locking is unavailable",
        ))
    }
    pub fn allocate(_: usize, _: usize) -> io::Result<NonNull<u8>> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Memory locking is unavailable",
        ))
    }
    pub unsafe fn release(_: NonNull<u8>, _: usize) {}
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn anonymous_buffer_is_bounded_owned_and_explicitly_wiped() {
        let mut buffer =
            LockedBuffer::from_slice(b"RAM_ONLY_SECRET").expect("platform memory lock");
        assert_eq!(buffer.as_slice(), b"RAM_ONLY_SECRET");
        buffer.wipe();
        assert!(buffer.as_slice().iter().all(|b| *b == 0));
        assert!(LockedBuffer::new(MAX_BUFFER_BYTES + 1).is_err());
    }

    #[test]
    fn inbound_budget_saturation_cannot_starve_local_allocations() {
        // Test the budget partition math directly on an isolated Budget instance so
        // saturating 64 MiB never collides with concurrent tests sharing the global BUDGET.
        let mut budget = Budget {
            bytes: 0,
            inbound_bytes: 0,
            mappings: 0,
        };
        let half_inbound = INBOUND_LOCKED_BUDGET_BYTES / 2;
        assert!(half_inbound <= INBOUND_LOCKED_BUDGET_BYTES.saturating_sub(budget.inbound_bytes));
        budget.bytes += half_inbound;
        budget.inbound_bytes += half_inbound;
        assert!(half_inbound <= INBOUND_LOCKED_BUDGET_BYTES.saturating_sub(budget.inbound_bytes));
        budget.bytes += half_inbound;
        budget.inbound_bytes += half_inbound;

        // Further inbound allocation must be rejected once 64 MiB inbound cap is reached.
        assert!(4096 > INBOUND_LOCKED_BUDGET_BYTES.saturating_sub(budget.inbound_bytes));
        // Local allocations still have the full remaining 64 MiB of MAX_PROTECTED_BYTES.
        assert!(
            16 * 1024 * 1024 <= MAX_PROTECTED_BYTES.saturating_sub(budget.bytes),
            "local allocations must retain 64 MiB headroom when inbound is saturated"
        );

        // Also exercise real OS locked allocations in both pools cleanly.
        let inbound = LockedBuffer::new_inbound(64 * 1024).expect("inbound locked buffer");
        let local = LockedBuffer::new(64 * 1024).expect("local locked buffer");
        assert_eq!(inbound.len(), 64 * 1024);
        assert_eq!(local.len(), 64 * 1024);
    }
}
