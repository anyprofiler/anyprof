//! Linux `x86_64` and `aarch64` on-CPU sampler.
//!
//! `perf_event_open` of `PERF_COUNT_SW_TASK_CLOCK` fires only while that
//! thread is scheduled, so an idle thread contributes no samples and the
//! target is never suspended. Each thread gets its own event and its own
//! ring buffer. This kernel rejects `PERF_FLAG_FD_OUTPUT` across threads,
//! because a per-task buffer cannot be shared with another task. User frames
//! come from offline DWARF `.eh_frame` unwinding (`framehop`) over
//! `PERF_SAMPLE_STACK_USER`, falling back to frame-pointer walking and the
//! kernel's user call chain. `-k` keeps kernel frames from the call chain.
//! Nothing here writes the target's memory or registers, and `ptrace` is not
//! used.
//!
//! Sampling this process is allowed. The event does not stop the sampler,
//! which is why [`crate::policy::reject_self_sample`] is not called.

use std::collections::HashMap;
use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use anyprof_core::{
    Error, Frame, PERF_SAMPLING_INTERVAL, Profile, RecordOptions, Runtime, Target, inspect,
    process_exists,
};
use framehop::Unwinder as _;

use crate::elf::{self, UserImage};
use crate::go_sym::{self, GoImage, GoMachine};
use crate::java::JavaVm;
use crate::kallsyms::{self, Kallsym};
use crate::maps::{self, MapSpan};
use crate::perf_parse::{self, ParsedSample};
use crate::policy::{self, LinuxDenial, SampleCollector};
use crate::python::{self, CountedStack, PythonVm};
use crate::walk::{self, SectionBytes, walk_frame_pointer};

type LinuxUnwinder = framehop::UnwinderNative<SectionBytes, framehop::MayAllocateDuringUnwind>;
type LinuxUnwindCache = framehop::CacheNative<framehop::MayAllocateDuringUnwind>;

#[cfg(target_arch = "x86_64")]
const USER_REGS: u64 = perf_parse::X86_USER_REGS;
#[cfg(target_arch = "aarch64")]
const USER_REGS: u64 = perf_parse::ARM64_USER_REGS;

#[cfg(target_arch = "x86_64")]
const HOST_GO_MACHINE: GoMachine = GoMachine::X86_64;
#[cfg(target_arch = "aarch64")]
const HOST_GO_MACHINE: GoMachine = GoMachine::Arm64;

const PERF_TYPE_SOFTWARE: u32 = 1;
const PERF_COUNT_SW_TASK_CLOCK: u64 = 1;
const SAMPLE_TYPE: u64 = (1 << 0) | (1 << 1) | (1 << 2) | (1 << 5) | (1 << 12) | (1 << 13);
const ATTR_SIZE: u32 = 96;
const FLAG_FD_CLOEXEC: u64 = 1 << 3;
// `PERF_EVENT_IOC_ENABLE` / `DISABLE` (`_IO('$', 0)` and `_IO('$', 1)`).
// `libc::Ioctl` is `c_ulong` with glibc and `c_int` with musl on Linux.
// A `u64` request compiles for glibc and fails for musl.
const IOC_ENABLE: libc::Ioctl = 0x2400;
const IOC_DISABLE: libc::Ioctl = 0x2401;
const DATA_HEAD: usize = 1024;
const DATA_TAIL: usize = 1032;
const DATA_OFFSET: usize = 1040;
const DATA_SIZE: usize = 1048;
const RECORD_SAMPLE: u32 = 9;
const RECORD_LOST: u32 = 2;
const RECORD_LOST_SAMPLES: u32 = 13;
const ELFCLASS64: u8 = 2;

/// `perf_event_attr` through `PERF_ATTR_SIZE_VER3` (96 bytes).
///
/// The flags word is little-endian, matching the kernel bitfield on 64-bit
/// little-endian Linux (`x86_64` and `aarch64`). The event is created disabled
/// and enabled after the ring exists.
#[repr(C)]
struct PerfEventAttr {
    type_: u32,
    size: u32,
    config: u64,
    sample_period: u64,
    sample_type: u64,
    read_format: u64,
    flags: u64,
    wakeup_events: u32,
    bp_type: u32,
    config1: u64,
    config2: u64,
    branch_sample_type: u64,
    sample_regs_user: u64,
    sample_stack_user: u32,
    clockid: i32,
}

const _: () = assert!(std::mem::size_of::<PerfEventAttr>() == ATTR_SIZE as usize);

enum AttachFail {
    /// `EINVAL` before any event existed. A smaller stack copy may be accepted.
    Shrink,
    Fatal(Error),
}

struct Mapped {
    fd: i32,
    tid: i32,
    /// `starttime` from `/proc/<pid>/task/<tid>/stat`. A reused tid has a new value.
    start: u64,
    ptr: *mut u8,
    len: usize,
    /// Set once `poll` reports `POLLHUP` / `POLLERR` so an exited thread's fd
    /// does not spin `poll` before the next thread-list refresh reaps it.
    hup: bool,
}

impl Drop for Mapped {
    fn drop(&mut self) {
        // SAFETY: `ptr`/`len` came from `mmap` of `fd`, and both are cleared
        // so a second drop is a no-op. Unmap first, then close.
        unsafe {
            if !self.ptr.is_null() && self.len > 0 {
                libc::munmap(self.ptr.cast(), self.len);
                self.ptr = std::ptr::null_mut();
                self.len = 0;
            }
            if self.fd >= 0 {
                libc::close(self.fd);
                self.fd = -1;
            }
        }
    }
}

struct Sampler {
    events: Vec<Mapped>,
    /// Task-clock period, in nanoseconds, used for threads that appear later.
    period: u64,
    /// User-stack copy the kernel accepted, in bytes.
    stack: u32,
    include_kernel: bool,
    /// Threads that existed but could not be mapped under the mlock limit.
    unmapped: u32,
}

struct SampleContext<'a> {
    pid: u32,
    include_kernel: bool,
    go_images: &'a [GoImage],
    python: &'a Option<PythonVm>,
    java: &'a Option<JavaVm>,
    unwinder: &'a LinuxUnwinder,
    unwind_cache: &'a mut LinuxUnwindCache,
}

pub(crate) fn record(
    target: &Target,
    opts: &RecordOptions,
    session_stop: &anyprof_core::StopGate,
    ready_tx: &std::sync::mpsc::SyncSender<Result<(), Error>>,
) -> Result<Profile, Error> {
    let interval = opts.sampling_interval.unwrap_or(PERF_SAMPLING_INTERVAL);
    if interval < Duration::from_micros(1) {
        return Err(Error::backend(
            "native",
            "sampling interval must be at least 1us",
        ));
    }
    let period = u64::try_from(interval.as_nanos()).map_err(|_| {
        Error::backend(
            "native",
            "sampling interval does not fit in a perf sample period",
        )
    })?;
    if period == 0 {
        return Err(Error::backend(
            "native",
            "sampling interval must be at least 1ns",
        ));
    }
    reject_foreign_elf(target.pid)?;

    let (sampler, _attr) = open_events(target.pid, period, opts.include_kernel)?;
    let mut sampler = sampler;
    let mut unwinder = LinuxUnwinder::new();
    let mut unwind_cache = LinuxUnwindCache::new();
    let mut python = None;
    let mut java = None;
    let mut table = ImageTable::new(target.pid, opts.language_unwind);
    table.sync(&mut unwinder, &mut unwind_cache, &mut python, &mut java);

    if !stop_requested(opts, session_stop)
        && let Err(errno) = sampler.enable()
    {
        return Err(Error::backend(
            "native",
            format!(
                "perf events for pid {} could not be enabled (errno {errno})",
                target.pid
            ),
        ));
    }
    let _ = ready_tx.send(Ok(()));

    let started = Instant::now();
    let maps_sync_period = Duration::from_millis(100);
    let mut next_maps_sync = started + maps_sync_period;
    let mut next_refresh = started;
    let mut collector = SampleCollector::new();
    let mut perf_origin = None;
    let mut lost = 0u64;
    loop {
        if stop_requested(opts, session_stop) {
            break;
        }
        if opts
            .duration
            .is_some_and(|limit| started.elapsed() >= limit)
        {
            break;
        }
        if Instant::now() >= next_maps_sync {
            table.sync(&mut unwinder, &mut unwind_cache, &mut python, &mut java);
            next_maps_sync = Instant::now() + maps_sync_period;
        }
        {
            let mut ctx = SampleContext {
                pid: target.pid,
                include_kernel: opts.include_kernel,
                go_images: &table.go_images,
                python: &python,
                java: &java,
                unwinder: &unwinder,
                unwind_cache: &mut unwind_cache,
            };
            if Instant::now() >= next_refresh {
                lost = lost.saturating_add(refresh(
                    &mut sampler,
                    &mut ctx,
                    started,
                    &mut perf_origin,
                    &mut collector,
                ));
                next_refresh += interval;
                let now = Instant::now();
                if next_refresh < now {
                    next_refresh = now;
                }
            }
            lost = lost.saturating_add(take_samples(
                &sampler,
                &mut ctx,
                started,
                &mut perf_origin,
                &mut collector,
            ));
        }
        let mut wake = next_refresh;
        if let Some(limit) = opts.duration {
            let end = started + limit;
            if wake > end {
                wake = end;
            }
        }
        let live_vm = python.is_some() || java.is_some();
        if live_vm {
            poll_events(&mut sampler.events, wake, opts, session_stop);
        } else {
            wait_until(wake, opts, session_stop);
        }
    }
    sampler.disable();
    table.sync(&mut unwinder, &mut unwind_cache, &mut python, &mut java);
    {
        let mut ctx = SampleContext {
            pid: target.pid,
            include_kernel: opts.include_kernel,
            go_images: &table.go_images,
            python: &python,
            java: &java,
            unwinder: &unwinder,
            unwind_cache: &mut unwind_cache,
        };
        lost = lost.saturating_add(take_samples(
            &sampler,
            &mut ctx,
            started,
            &mut perf_origin,
            &mut collector,
        ));
    }
    let elapsed = started.elapsed();
    if lost > 0 {
        tracing::warn!(lost, pid = target.pid, "perf ring buffer dropped samples");
        eprintln!(
            "anyprof: the perf ring buffer dropped {lost} samples; the profile is missing those hits"
        );
    }
    if sampler.unmapped > 0 {
        eprintln!(
            "anyprof: {} thread(s) of pid {} had no perf buffer (kernel.perf_event_mlock_kb). Those threads were not sampled. anyprof does not change that sysctl.",
            sampler.unmapped, target.pid
        );
    }

    let kernel_symbols = if opts.include_kernel {
        load_kallsyms()
    } else {
        Vec::new()
    };
    tracing::debug!(
        pid = target.pid,
        images = table.images.len(),
        kernel_symbols = kernel_symbols.len(),
        "native symbol tables loaded"
    );

    let comm = inspect(target.pid).and_then(|snapshot| snapshot.comm);
    Ok(finish_profile(
        target.pid,
        comm,
        collector,
        &table.images,
        &kernel_symbols,
        elapsed,
        interval,
    ))
}

fn stop_requested(opts: &RecordOptions, session_stop: &anyprof_core::StopGate) -> bool {
    opts.stop.stop_requested() || session_stop.stop_requested()
}

fn open_events(
    pid: u32,
    period: u64,
    include_kernel: bool,
) -> Result<(Sampler, PerfEventAttr), Error> {
    let mut stack = 8192u32;
    loop {
        let attr = event_attr(period, stack, include_kernel);
        match attach(pid, &attr) {
            Ok(sampler) => return Ok((sampler, attr)),
            Err(AttachFail::Shrink) if stack > 2048 => stack /= 2,
            Err(AttachFail::Shrink) if stack > 0 => stack = 0,
            Err(AttachFail::Shrink) => {
                return Err(Error::backend("native", invalid_event(pid, period, stack)));
            }
            Err(AttachFail::Fatal(err)) => return Err(err),
        }
    }
}

fn event_attr(period: u64, stack: u32, include_kernel: bool) -> PerfEventAttr {
    PerfEventAttr {
        type_: PERF_TYPE_SOFTWARE,
        size: ATTR_SIZE,
        config: PERF_COUNT_SW_TASK_CLOCK,
        sample_period: period,
        sample_type: SAMPLE_TYPE,
        read_format: 0,
        flags: perf_parse::event_flags(include_kernel),
        wakeup_events: 1,
        bp_type: 0,
        config1: 0,
        config2: 0,
        branch_sample_type: 0,
        sample_regs_user: USER_REGS,
        sample_stack_user: stack,
        clockid: 0,
    }
}

fn attach(pid: u32, attr: &PerfEventAttr) -> Result<Sampler, AttachFail> {
    let threads = list_threads(pid)
        .map_err(|message| AttachFail::Fatal(Error::backend("native", message)))?;
    if threads.is_empty() {
        return Err(AttachFail::Fatal(Error::backend(
            "native",
            format!("pid {pid} has no threads to sample"),
        )));
    }
    let mut sampler = Sampler {
        events: Vec::new(),
        period: attr.sample_period,
        stack: attr.sample_stack_user,
        include_kernel: attr_includes_kernel(attr),
        unmapped: 0,
    };
    let mut denied = None;
    let mut other = None;
    for thread in threads {
        match open_one(thread.tid, attr) {
            Ok(fd) => match map_ring(fd) {
                Ok((ptr, len)) => sampler.events.push(Mapped {
                    fd,
                    tid: thread.tid,
                    start: thread.start,
                    ptr,
                    len,
                    hup: false,
                }),
                Err(err) => {
                    unsafe { libc::close(fd) };
                    if sampler.events.is_empty() {
                        return Err(AttachFail::Fatal(Error::backend("native", map_error(err))));
                    }
                    sampler.unmapped = sampler.unmapped.saturating_add(1);
                }
            },
            Err(OpenError::Denied(errno)) if sampler.events.is_empty() => {
                denied = Some(errno);
                break;
            }
            Err(OpenError::Denied(_)) => {}
            Err(OpenError::Invalid) if sampler.events.is_empty() => {
                return Err(AttachFail::Shrink);
            }
            Err(OpenError::Invalid) => other = Some(22),
            Err(OpenError::Gone) => {}
            Err(OpenError::Other(errno)) => other = Some(errno),
        }
    }
    if sampler.events.is_empty() {
        if let Some(errno) = denied {
            return Err(AttachFail::Fatal(Error::backend(
                "native",
                permission_error(pid, errno, attr_includes_kernel(attr)),
            )));
        }
        if let Some(errno) = other {
            return Err(AttachFail::Fatal(Error::backend(
                "native",
                format!("perf_event_open failed for pid {pid} (errno {errno})"),
            )));
        }
        let why = if process_exists(pid) {
            format!("perf_event_open could not attach to any thread of pid {pid}")
        } else {
            format!("pid {pid} is not running")
        };
        return Err(AttachFail::Fatal(Error::backend("native", why)));
    }
    Ok(sampler)
}

fn attr_includes_kernel(attr: &PerfEventAttr) -> bool {
    attr.flags & (1 << 5) == 0
}

#[derive(Debug)]
enum OpenError {
    Denied(i32),
    Invalid,
    Gone,
    Other(i32),
}

fn open_one(tid: i32, attr: &PerfEventAttr) -> Result<i32, OpenError> {
    // SAFETY: `attr` is a 96-byte `perf_event_attr`. The call creates a
    // read-only sampling event for one thread. It does not write the
    // target's memory or registers and does not stop the thread.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_perf_event_open,
            attr as *const PerfEventAttr,
            tid,
            -1i32,
            -1i32,
            FLAG_FD_CLOEXEC,
        )
    };
    if rc < 0 {
        return Err(classify(errno_now()));
    }
    Ok(rc as i32)
}

fn classify(errno: i32) -> OpenError {
    match errno {
        1 | 13 => OpenError::Denied(errno),
        22 => OpenError::Invalid,
        3 => OpenError::Gone,
        other => OpenError::Other(other),
    }
}

fn map_ring(fd: i32) -> Result<(*mut u8, usize), i32> {
    let page = page_size();
    let mut pages = data_pages(read_sysctl("/proc/sys/kernel/perf_event_mlock_kb"), page);
    loop {
        let len = page.saturating_mul(pages.saturating_add(1));
        // SAFETY: a shared mapping of `len` bytes so the kernel can publish
        // samples for this thread. `Mapped` unmaps it.
        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                fd,
                0,
            )
        };
        if ptr != libc::MAP_FAILED {
            return Ok((ptr.cast(), len));
        }
        let err = errno_now();
        if pages > 4 {
            pages /= 2;
            continue;
        }
        return Err(err);
    }
}

/// Data pages in one thread's ring, always a power of two.
///
/// `perf_event_open` accepts `1 + 2^n` pages (one metadata page plus the data
/// ring). A request for 15 data pages is `EINVAL`, and the old retry then
/// landed on 4. This asks for the largest power of two from 4 through 32
/// that fits in one eighth of `perf_event_mlock_kb`, leaving room for other
/// threads. 512 KiB, the usual limit, yields 8 data pages.
fn data_pages(mlock_kb: Option<i32>, page: usize) -> usize {
    let kb = mlock_kb
        .and_then(|value| usize::try_from(value).ok())
        .unwrap_or(512)
        .max(32);
    let page = page.max(1);
    let budget = kb.saturating_mul(1024) / 8;
    let data = budget.saturating_div(page).saturating_sub(1);
    let mut sized = 4usize;
    while sized < 32 && sized.saturating_mul(2) <= data {
        sized = sized.saturating_mul(2);
    }
    if data < 4 { 4 } else { sized }
}

fn map_error(errno: i32) -> String {
    format!(
        "cannot map the perf ring buffer (errno {errno}). \
         kernel.perf_event_mlock_kb limits how much an unprivileged process can lock. \
         anyprof does not change that sysctl."
    )
}

/// Attach threads that appeared, and drain rings for threads that exited.
///
/// The drain happens before the mapping is dropped, so the last samples of a
/// short-lived thread are kept. A tid is the same thread only when its
/// `starttime` still matches. A reused tid is drained and opened again.
fn refresh(
    sampler: &mut Sampler,
    ctx: &mut SampleContext<'_>,
    started: Instant,
    perf_origin: &mut Option<u64>,
    collector: &mut SampleCollector,
) -> u64 {
    let Ok(live) = list_threads(ctx.pid) else {
        return 0;
    };
    let mut lost = 0u64;
    let mut retained = Vec::with_capacity(sampler.events.len());
    for event in sampler.events.drain(..) {
        if same_thread(event.tid, event.start, &live) {
            retained.push(event);
            continue;
        }
        let _ = ioctl_req(event.fd, IOC_DISABLE);
        lost = lost.saturating_add(ingest_mapped(&event, ctx, started, perf_origin, collector));
    }
    sampler.events = retained;
    let attr = event_attr(sampler.period, sampler.stack, sampler.include_kernel);
    for thread in &live {
        if sampler.has_thread(thread.tid, thread.start) {
            continue;
        }
        let Ok(fd) = open_one(thread.tid, &attr) else {
            continue;
        };
        match map_ring(fd) {
            Ok((ptr, len)) => {
                let mapped = Mapped {
                    fd,
                    tid: thread.tid,
                    start: thread.start,
                    ptr,
                    len,
                    hup: false,
                };
                if ioctl_req(mapped.fd, IOC_ENABLE) {
                    sampler.events.push(mapped);
                } else {
                    sampler.unmapped = sampler.unmapped.saturating_add(1);
                }
            }
            Err(_) => {
                unsafe { libc::close(fd) };
                sampler.unmapped = sampler.unmapped.saturating_add(1);
            }
        }
    }
    lost
}

fn same_thread(tid: i32, start: u64, live: &[LiveThread]) -> bool {
    live.iter()
        .any(|thread| thread.tid == tid && thread.start == start)
}

impl Sampler {
    fn has_thread(&self, tid: i32, start: u64) -> bool {
        self.events
            .iter()
            .any(|event| event.tid == tid && event.start == start)
    }

    fn enable(&self) -> Result<(), i32> {
        for event in &self.events {
            if !ioctl_req(event.fd, IOC_ENABLE) {
                return Err(errno_now());
            }
        }
        Ok(())
    }

    fn disable(&self) {
        for event in &self.events {
            let _ = ioctl_req(event.fd, IOC_DISABLE);
        }
    }

    fn drain(&self) -> (Vec<ParsedSample>, u64) {
        let mut samples = Vec::new();
        let mut lost = 0u64;
        for event in &self.events {
            let (part, part_lost) = drain_mapped(event);
            samples.extend(part);
            lost = lost.saturating_add(part_lost);
        }
        (samples, lost)
    }
}

fn drain_mapped(mapped: &Mapped) -> (Vec<ParsedSample>, u64) {
    if mapped.ptr.is_null() || mapped.len < DATA_SIZE + 8 {
        return (Vec::new(), 0);
    }
    let Some((data_ptr, data_len)) = data_region(mapped.ptr, mapped.len) else {
        return (Vec::new(), 0);
    };
    // SAFETY: `data_head` and `data_tail` sit at fixed offsets in the perf
    // mmap header. The kernel publishes `data_head`; this process publishes
    // `data_tail`. Both are 8-byte aligned because mmap is page aligned.
    // Acquire orders the header read before the record bytes. Release orders
    // those reads before the tail update so the kernel does not overwrite
    // unread samples.
    let head_ptr = unsafe { mapped.ptr.add(DATA_HEAD).cast::<u64>() };
    let tail_ptr = unsafe { mapped.ptr.add(DATA_TAIL).cast::<u64>() };
    let head = unsafe { AtomicU64::from_ptr(head_ptr).load(Ordering::Acquire) };
    let mut tail = unsafe { AtomicU64::from_ptr(tail_ptr).load(Ordering::Relaxed) };
    if head == tail {
        return (Vec::new(), 0);
    }
    let data = unsafe { std::slice::from_raw_parts(data_ptr, data_len) };
    let mut samples = Vec::new();
    let mut lost = 0u64;
    if head.wrapping_sub(tail) > data_len as u64 {
        lost = lost.saturating_add(1);
        tail = head;
    }
    while tail < head {
        let Some(header) = perf_parse::read_ring(data, tail, 8) else {
            break;
        };
        let kind = u32::from_le_bytes(header[0..4].try_into().unwrap());
        let size = u16::from_le_bytes(header[6..8].try_into().unwrap()) as usize;
        if size < 8 || size > data_len || tail.saturating_add(size as u64) > head {
            lost = lost.saturating_add(1);
            tail = head;
            break;
        }
        let Some(record) = perf_parse::read_ring(data, tail, size) else {
            break;
        };
        if kind == RECORD_SAMPLE {
            if let Some(sample) = perf_parse::parse_sample_timed(&record, USER_REGS, true) {
                samples.push(sample);
            }
        } else if kind == RECORD_LOST && record.len() >= 24 {
            let count = u64::from_le_bytes(record[16..24].try_into().unwrap());
            lost = lost.saturating_add(count);
        } else if kind == RECORD_LOST_SAMPLES && record.len() >= 16 {
            let count = u64::from_le_bytes(record[8..16].try_into().unwrap());
            lost = lost.saturating_add(count);
        }
        tail = tail.saturating_add(size as u64);
    }
    unsafe { AtomicU64::from_ptr(tail_ptr).store(tail, Ordering::Release) };
    (samples, lost)
}

impl Drop for Sampler {
    fn drop(&mut self) {
        self.disable();
        self.events.clear();
    }
}

fn data_region(base: *mut u8, len: usize) -> Option<(*const u8, usize)> {
    let offset = read_header_u64(base, DATA_OFFSET) as usize;
    let size = read_header_u64(base, DATA_SIZE) as usize;
    if offset > 0 && size > 0 && offset.saturating_add(size) <= len {
        return Some((unsafe { base.add(offset) }, size));
    }
    let page = page_size();
    if len > page {
        Some((unsafe { base.add(page) }, len - page))
    } else {
        None
    }
}

fn read_header_u64(base: *mut u8, offset: usize) -> u64 {
    let mut buf = [0u8; 8];
    unsafe {
        std::ptr::copy_nonoverlapping(base.add(offset), buf.as_mut_ptr(), 8);
    }
    u64::from_le_bytes(buf)
}

fn take_samples(
    sampler: &Sampler,
    ctx: &mut SampleContext<'_>,
    started: Instant,
    perf_origin: &mut Option<u64>,
    collector: &mut SampleCollector,
) -> u64 {
    let (samples, lost) = sampler.drain();
    record_samples(samples, ctx, started, perf_origin, collector);
    lost
}

fn ingest_mapped(
    mapped: &Mapped,
    ctx: &mut SampleContext<'_>,
    started: Instant,
    perf_origin: &mut Option<u64>,
    collector: &mut SampleCollector,
) -> u64 {
    let (samples, lost) = drain_mapped(mapped);
    record_samples(samples, ctx, started, perf_origin, collector);
    lost
}

fn record_samples(
    samples: Vec<ParsedSample>,
    ctx: &mut SampleContext<'_>,
    started: Instant,
    perf_origin: &mut Option<u64>,
    collector: &mut SampleCollector,
) {
    let drain_ns = u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX);
    let pid = ctx.pid;
    for sample in samples {
        if sample.pid != pid && sample.pid != 0 {
            continue;
        }
        let Some(key) = assemble_addresses(&sample, ctx) else {
            continue;
        };
        if !key.recordable() {
            continue;
        }
        let offset_ns = match sample.time {
            Some(perf_ns) => {
                let origin = *perf_origin.get_or_insert_with(|| perf_ns.saturating_sub(drain_ns));
                perf_ns.saturating_sub(origin)
            }
            None => drain_ns,
        };
        collector.record(u64::from(sample.tid), offset_ns, key, |tid| {
            std::fs::read_to_string(format!("/proc/{pid}/task/{tid}/comm")).ok()
        });
    }
}

/// Leaf-first addresses and how many leading frames are kernel addresses.
///
/// The kernel section and the user section each have their own leaf, so
/// symbol lookup subtracts one byte only from the saved frames of that section.
fn assemble_addresses(sample: &ParsedSample, ctx: &mut SampleContext<'_>) -> Option<CountedStack> {
    let pid = ctx.pid;
    assemble_addresses_with(sample, ctx, &mut |addr, buf| {
        crate::python::read_process(pid, addr, buf)
    })
}

fn assemble_addresses_with<R>(
    sample: &ParsedSample,
    ctx: &mut SampleContext<'_>,
    live_read: &mut R,
) -> Option<CountedStack>
where
    R: FnMut(u64, &mut [u8]) -> bool,
{
    let (kernel_chain, user_chain) = perf_parse::split_callchain(&sample.callchain);
    let mut kernel = if ctx.include_kernel {
        kernel_chain
    } else {
        Vec::new()
    };
    if ctx.include_kernel && kernel.is_empty() && perf_parse::is_kernel_address(sample.ip) {
        kernel.push(sample.ip);
    }
    kernel.truncate(walk::MAX_FRAMES);

    let pc = sample
        .user_ip
        .map(walk::strip_pac_code)
        .filter(|&ip| walk::plausible_user_address(ip))
        .or_else(|| {
            let ip = walk::strip_pac_code(sample.ip);
            walk::plausible_user_address(ip).then_some(ip)
        })
        .unwrap_or(0);
    let fp = sample.user_fp.unwrap_or(0);
    let sp = sample.user_sp.unwrap_or(0);
    let lr = sample.user_lr.map(walk::strip_pac_code).unwrap_or(0);
    let stack = sample.stack.as_slice();
    if let Some(vm) = ctx.java {
        let mut read_java = |addr: u64, buf: &mut [u8]| {
            if read_copied_stack(stack, sp, addr, buf) {
                true
            } else {
                live_read(addr, buf)
            }
        };
        if let Some(frames) = vm.frames(pc, sp, fp, &mut read_java) {
            // Stack return addresses and interpreter slots within the copied
            // `PERF_SAMPLE_STACK_USER` window come from the kernel's interrupt
            // snapshot, while CodeCache and Metaspace reads fall back to
            // `process_vm_readv`.
            return Some(CountedStack::Java {
                kernel,
                native: Vec::new(),
                frames,
            });
        }
    }
    if let Some(vm) = ctx.python
        && let Some(frames) = vm.frames(u64::from(sample.tid), pc, live_read)
    {
        // `poll_events` wakes as soon as a sample is published to minimize lag
        // before reading the thread's `_PyInterpreterFrame` chain.
        return Some(CountedStack::Python {
            kernel,
            native: Vec::new(),
            frames,
        });
    }
    // Go's pcsp walk uses the copied user stack. A leaf that is not a Go
    // function keeps the DWARF / frame-pointer walk below.
    let go_walk = go_sym::unwind(
        ctx.go_images,
        pc,
        sp,
        lr,
        HOST_GO_MACHINE,
        |addr, buf| read_copied_stack(stack, sp, addr, buf),
        walk::strip_pac_code,
    );
    if let Some(mut user) = go_walk {
        user.truncate(walk::MAX_FRAMES);
        if kernel.is_empty() && user.is_empty() {
            return None;
        }
        let kernel_len = u16::try_from(kernel.len()).unwrap_or(u16::MAX);
        let mut frames = kernel;
        frames.extend(user);
        return Some(CountedStack::Addresses { frames, kernel_len });
    }

    let mut user = unwind_user_stack(
        ctx.unwinder,
        ctx.unwind_cache,
        pc,
        sp,
        fp,
        lr,
        stack,
        user_chain,
    );
    if user.is_empty() {
        let raw_ip = walk::strip_pac_code(sample.ip);
        if walk::plausible_user_address(raw_ip) {
            user.push(raw_ip);
        }
    }
    user.truncate(walk::MAX_FRAMES);

    if let Some(vm) = ctx.java {
        let mut read_java = |addr: u64, buf: &mut [u8]| {
            if read_copied_stack(stack, sp, addr, buf) {
                true
            } else {
                live_read(addr, buf)
            }
        };
        if let Some(java_frames) = vm.anchor_frames(u64::from(sample.tid), sp, &mut read_java) {
            let native = vm.slice_external_native(&user, &mut read_java);
            return Some(CountedStack::Java {
                kernel,
                native,
                frames: java_frames,
            });
        }
    }
    if let Some(vm) = ctx.python
        && !vm.in_image(pc)
        && let Some(py_frames) = vm.thread_frames_any_pc(u64::from(sample.tid), live_read)
    {
        let native = vm.slice_external_native(&user);
        return Some(CountedStack::Python {
            kernel,
            native,
            frames: py_frames,
        });
    }

    if kernel.is_empty() && user.is_empty() {
        return None;
    }
    let kernel_len = u16::try_from(kernel.len()).unwrap_or(u16::MAX);
    let mut frames = kernel;
    frames.extend(user);
    Some(CountedStack::Addresses { frames, kernel_len })
}

#[allow(clippy::too_many_arguments)]
fn unwind_user_stack(
    unwinder: &LinuxUnwinder,
    unwind_cache: &mut LinuxUnwindCache,
    pc: u64,
    sp: u64,
    fp: u64,
    lr: u64,
    stack: &[u8],
    user_chain: Vec<u64>,
) -> Vec<u64> {
    if !walk::plausible_user_address(pc) {
        return perf_parse::choose_user_frames(Vec::new(), user_chain);
    }
    #[cfg(target_arch = "x86_64")]
    let regs = framehop::x86_64::UnwindRegsX86_64::new(pc, sp, fp);
    #[cfg(target_arch = "aarch64")]
    let regs = framehop::aarch64::UnwindRegsAarch64::new_with_ptr_auth_mask(
        walk::aarch64_ptr_auth_mask(unwinder.max_known_code_address(), walk::USER_ADDR_LIMIT),
        lr,
        sp,
        fp,
    );
    let mut read_word = |addr: u64| -> Result<u64, ()> {
        let mut buf = [0u8; 8];
        if read_copied_stack(stack, sp, addr, &mut buf) {
            Ok(u64::from_le_bytes(buf))
        } else {
            Err(())
        }
    };
    let mut walked = Vec::new();
    let mut ended_at_root = false;
    let mut hit_stack_end = false;
    {
        let mut iter = unwinder.iter_frames(pc, regs, unwind_cache, &mut read_word);
        while walked.len() < walk::MAX_FRAMES {
            match iter.next() {
                Ok(Some(frame)) => {
                    let addr = walk::strip_pac_code(frame.address());
                    if !walk::plausible_user_address(addr) {
                        break;
                    }
                    walked.push(addr);
                }
                Ok(None) | Err(framehop::Error::ReturnAddressIsNull) => {
                    ended_at_root = true;
                    break;
                }
                Err(framehop::Error::CouldNotReadStack(_)) => {
                    hit_stack_end = true;
                    break;
                }
                Err(_) => break,
            }
        }
    }
    if walked.len() <= 1 && !ended_at_root {
        walked = walk_frame_pointer(pc, fp, lr, |addr, buf| {
            read_copied_stack(stack, sp, addr, buf)
        });
    } else if hit_stack_end
        && walked.len() >= 2
        && let Some(&tail) = walked.last()
        && let Some(pos) = user_chain.iter().rposition(|&addr| addr == tail)
    {
        for &caller in &user_chain[pos + 1..] {
            if walked.len() >= walk::MAX_FRAMES {
                break;
            }
            let caller = walk::strip_pac_code(caller);
            if walk::plausible_user_address(caller) {
                walked.push(caller);
            }
        }
    }
    perf_parse::choose_user_frames(walked, user_chain)
}

fn read_copied_stack(stack: &[u8], sp: u64, addr: u64, buf: &mut [u8]) -> bool {
    let Some(offset) = addr.checked_sub(sp) else {
        return false;
    };
    let Ok(offset) = usize::try_from(offset) else {
        return false;
    };
    let Some(end) = offset.checked_add(buf.len()) else {
        return false;
    };
    if end > stack.len() {
        return false;
    }
    buf.copy_from_slice(&stack[offset..end]);
    true
}

fn finish_profile(
    pid: u32,
    comm: Option<String>,
    collector: SampleCollector,
    images: &[UserImage],
    kernel_symbols: &[Kallsym],
    elapsed: Duration,
    interval: Duration,
) -> Profile {
    let (stacks, samples) = collector.finish(|key| match key {
        CountedStack::Addresses { frames, kernel_len } => {
            let kernel_len = kernel_len as usize;
            frames
                .into_iter()
                .enumerate()
                .map(|(index, addr)| {
                    let leaf = index == 0 || (kernel_len > 0 && index == kernel_len);
                    if index < kernel_len {
                        kernel_frame(kernel_symbols, addr, leaf)
                    } else {
                        user_frame(images, addr, leaf)
                    }
                })
                .collect()
        }
        CountedStack::Python {
            kernel,
            native,
            frames,
        } => {
            let mut out = Vec::with_capacity(kernel.len() + native.len() + frames.len());
            for (index, addr) in kernel.into_iter().enumerate() {
                out.push(kernel_frame(kernel_symbols, addr, index == 0));
            }
            for (index, addr) in native.into_iter().enumerate() {
                out.push(user_frame(images, addr, index == 0));
            }
            out.extend(python::python_profile_frames(&frames));
            out
        }
        CountedStack::Java {
            kernel,
            native,
            frames,
        } => {
            let mut out = Vec::with_capacity(kernel.len() + native.len() + frames.len());
            for (index, addr) in kernel.into_iter().enumerate() {
                out.push(kernel_frame(kernel_symbols, addr, index == 0));
            }
            for (index, addr) in native.into_iter().enumerate() {
                out.push(user_frame(images, addr, index == 0));
            }
            out.extend(crate::java::java_profile_frames(&frames));
            out
        }
    });
    Profile {
        pid,
        comm,
        duration: elapsed,
        period: Some(interval),
        stacks,
        samples,
        raw_cpuprofile: None,
    }
}

fn user_frame(images: &[UserImage], addr: u64, leaf: bool) -> Frame {
    let lookup = policy::symbol_lookup_address(addr, leaf);
    if let Some(frame) = go_user_frame(images, lookup, addr) {
        return frame;
    }
    if lookup != addr
        && let Some(frame) = go_user_frame(images, addr, addr)
    {
        return frame;
    }
    let named = elf::name_for(images, addr, leaf);
    let module = named.map(|(_, module, _)| module.to_string()).or_else(|| {
        images
            .iter()
            .find(|image| image.contains(lookup) || image.contains(addr))
            .map(|image| image.module.clone())
    });
    let (name, runtime) = named
        .map(|(name, _, runtime)| (name, runtime))
        .unwrap_or(("", Runtime::Native));
    let mut frame = Frame::new(runtime, name);
    frame.address = Some(addr);
    frame.module = module;
    if let Some((file, line)) = elf::location_for(images, addr, leaf) {
        frame.file = Some(file.to_string());
        frame.line = Some(line);
    }
    frame
}

fn go_user_frame(images: &[UserImage], lookup: u64, addr: u64) -> Option<Frame> {
    for image in images {
        let Some(go) = &image.go else {
            continue;
        };
        let Some(symbol) = go.symbol(lookup) else {
            continue;
        };
        let mut frame = Frame::new(Runtime::Go, symbol.name);
        frame.file = symbol.file;
        frame.line = symbol.line;
        frame.address = Some(addr);
        frame.module = Some(image.module.clone());
        return Some(frame);
    }
    None
}

fn kernel_frame(symbols: &[Kallsym], addr: u64, leaf: bool) -> Frame {
    let lookup = policy::symbol_lookup_address(addr, leaf);
    let name = kallsyms::name_at(symbols, lookup)
        .or_else(|| kallsyms::name_at(symbols, addr))
        .unwrap_or("");
    let mut frame = Frame::new(Runtime::Kernel, name);
    frame.address = Some(addr);
    frame.module = Some("kernel".to_string());
    frame
}

const MAX_MAPPED_IMAGES: usize = 4096;

struct ImageTable {
    pid: u32,
    language_unwind: anyprof_core::LanguageUnwind,
    last_maps: String,
    exe_anchor: Option<(String, u64)>,
    seen_keys: std::collections::HashSet<(String, u64)>,
    images: Vec<UserImage>,
    go_images: Vec<GoImage>,
}

impl ImageTable {
    fn new(pid: u32, language_unwind: anyprof_core::LanguageUnwind) -> Self {
        Self {
            pid,
            language_unwind,
            last_maps: String::new(),
            exe_anchor: None,
            seen_keys: std::collections::HashSet::new(),
            images: Vec::new(),
            go_images: Vec::new(),
        }
    }

    fn sync(
        &mut self,
        unwinder: &mut LinuxUnwinder,
        unwind_cache: &mut LinuxUnwindCache,
        python: &mut Option<PythonVm>,
        java: &mut Option<JavaVm>,
    ) {
        let Ok(text) = std::fs::read_to_string(format!("/proc/{}/maps", self.pid)) else {
            return;
        };
        if text.is_empty() || text == self.last_maps {
            if self.language_unwind.allows_java() && java.is_none() {
                *java = crate::java::attach_linux(self.pid);
            }
            return;
        }
        self.last_maps = text;

        let spans = maps::parse_maps(&self.last_maps);
        let mut order = Vec::new();
        let mut groups: HashMap<String, Vec<MapSpan>> = HashMap::new();
        for span in spans {
            let key = maps::live_path(&span.path).to_string();
            if !groups.contains_key(&key) {
                order.push(key.clone());
            }
            groups.entry(key).or_default().push(span);
        }

        if let Some((anchor_path, anchor_start)) = &self.exe_anchor {
            let still_mapped = groups
                .get(anchor_path)
                .and_then(|g| g.iter().map(|s| s.start).min())
                == Some(*anchor_start);
            if !still_mapped && !groups.is_empty() {
                // `execve` unmapped the initial executable and replaced the address space.
                *unwinder = LinuxUnwinder::new();
                *unwind_cache = LinuxUnwindCache::new();
                *python = None;
                *java = None;
                self.exe_anchor = None;
                self.seen_keys.clear();
                self.images.clear();
                self.go_images.clear();
            }
        }
        if self.exe_anchor.is_none() {
            self.exe_anchor = order.iter().find_map(|path| {
                let g = groups.get(path)?;
                g.iter().any(|s| s.executable).then(|| {
                    let start = g.iter().map(|s| s.start).min().unwrap_or(0);
                    (path.clone(), start)
                })
            });
        }

        let mut added_any = false;
        for mapped_path in order {
            if self.images.len() >= MAX_MAPPED_IMAGES {
                break;
            }
            let Some(group) = groups.remove(&mapped_path) else {
                continue;
            };
            let start = group.iter().map(|span| span.start).min().unwrap_or(0);
            if !self.seen_keys.insert((mapped_path.clone(), start)) {
                continue;
            }
            added_any = true;
            let open_path = maps::resolve_mapped_path(self.pid, &mapped_path);
            let image = image_from_group(&mapped_path, &open_path, &group, self.language_unwind);
            image.register_unwind_modules(unwinder);
            if let Some(go) = &image.go {
                self.go_images.push(go.clone());
            }
            self.images.push(image);
        }

        if added_any && self.language_unwind.allows_python() && python.is_none() {
            *python = python::attach_linux(self.pid);
        }
        if self.language_unwind.allows_java() && java.is_none() {
            *java = crate::java::attach_linux(self.pid);
        }
    }
}

fn image_from_group(
    mapped_path: &str,
    open_path: &Path,
    group: &[MapSpan],
    language_unwind: anyprof_core::LanguageUnwind,
) -> UserImage {
    let mut image = image_from_elf(mapped_path, open_path, group, language_unwind);
    // One scan per mapped file. libc and the dynamic linker miss and stay
    // native; the Rust executable hits and labels its `::` paths.
    image.rust_image = crate::rust_image::file_is_rust(open_path);
    image
}

fn image_from_elf(
    mapped_path: &str,
    open_path: &Path,
    group: &[MapSpan],
    language_unwind: anyprof_core::LanguageUnwind,
) -> UserImage {
    let start = group.iter().map(|span| span.start).min().unwrap_or(0);
    let end = group.iter().map(|span| span.end).max().unwrap_or(start);
    let module = maps::module_name(mapped_path);
    let Some(elf) = elf::parse_path(open_path) else {
        return UserImage::range_only(start, end, module);
    };
    if !elf::is_host_linux_elf(&elf) {
        return UserImage::range_only(start, end, module);
    }
    let anchor = group
        .iter()
        .find(|span| span.executable)
        .unwrap_or(&group[0]);
    let Some(bias) = elf::load_bias(anchor.start, anchor.offset, &elf.loads, page_size() as u64)
    else {
        return UserImage::range_only(start, end, module);
    };
    let mut image = UserImage::from_elf(start, end, module, &elf, bias);
    let exec_spans: Vec<(u64, u64)> = group
        .iter()
        .filter(|span| span.executable && span.end > span.start)
        .map(|span| (span.start, span.end))
        .collect();
    if !exec_spans.is_empty() {
        image.exec_spans = exec_spans;
    }
    image.go = language_unwind
        .allows_go()
        .then(|| go_sym::open_image_at(open_path, bias))
        .flatten();
    image
}

fn load_kallsyms() -> Vec<Kallsym> {
    let text = std::fs::read_to_string("/proc/kallsyms").unwrap_or_default();
    let symbols = kallsyms::parse_kallsyms(&text);
    if text.trim().is_empty() {
        tracing::warn!(
            "/proc/kallsyms could not be read; -k frames will keep raw addresses. anyprof will not change kernel.kptr_restrict"
        );
    } else if !kallsyms::visible(&symbols) {
        tracing::warn!(
            "kernel symbol addresses are hidden; -k frames will keep raw addresses. kernel.kptr_restrict controls this, and anyprof will not change it"
        );
    }
    symbols
}

fn reject_foreign_elf(pid: u32) -> Result<(), Error> {
    let mut file = match File::open(format!("/proc/{pid}/exe")) {
        Ok(file) => file,
        Err(_) => return Ok(()),
    };
    let mut bytes = [0u8; 20];
    if file.read(&mut bytes).unwrap_or(0) < 20 || bytes[0..4] != *b"\x7fELF" {
        return Ok(());
    }
    let class = bytes[4];
    let machine = u16::from_le_bytes([bytes[18], bytes[19]]);
    if class == ELFCLASS64 && machine == elf::HOST_ELF_MACHINE {
        return Ok(());
    }
    Err(Error::backend(
        "native",
        format!(
            "cannot sample pid {pid}: native sampling on Linux {} expects 64-bit ELF machine {}; this process is ELF class {class} machine {machine}",
            std::env::consts::ARCH,
            elf::HOST_ELF_MACHINE
        ),
    ))
}

struct LiveThread {
    tid: i32,
    start: u64,
}

fn list_threads(pid: u32) -> Result<Vec<LiveThread>, String> {
    let dir = std::fs::read_dir(format!("/proc/{pid}/task"))
        .map_err(|err| format!("cannot read /proc/{pid}/task ({err})"))?;
    let mut threads = Vec::new();
    for entry in dir {
        let Ok(entry) = entry else {
            continue;
        };
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        let Ok(tid) = name.parse::<i32>() else {
            continue;
        };
        if tid <= 0 {
            continue;
        }
        let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/task/{tid}/stat")) else {
            continue;
        };
        let Some(start) = task_starttime(&stat) else {
            continue;
        };
        threads.push(LiveThread { tid, start });
    }
    threads.sort_unstable_by_key(|thread| thread.tid);
    if let Ok(leader) = i32::try_from(pid)
        && let Some(index) = threads.iter().position(|thread| thread.tid == leader)
    {
        threads.swap(0, index);
    }
    Ok(threads)
}

/// Field 22 of `/proc/<pid>/task/<tid>/stat`, after the comm in parentheses.
fn task_starttime(stat: &str) -> Option<u64> {
    let rest = stat.rsplit_once(')')?.1;
    rest.split_whitespace().nth(19)?.parse().ok()
}

fn permission_error(pid: u32, errno: i32, kernel: bool) -> String {
    let mut text = policy::linux_perf_denied(LinuxDenial {
        pid,
        errno,
        paranoid: read_sysctl("/proc/sys/kernel/perf_event_paranoid"),
        ptrace_scope: read_sysctl("/proc/sys/kernel/yama/ptrace_scope"),
        target_uid: target_uid(pid),
        self_uid: unsafe { libc::geteuid() },
        kernel,
    });
    if errno == 22 {
        text.push(' ');
        text.push_str(&invalid_event(pid, 0, 0));
    }
    text
}

fn invalid_event(pid: u32, period: u64, stack: u32) -> String {
    let rate = std::fs::read_to_string("/proc/sys/kernel/perf_event_max_sample_rate")
        .ok()
        .map(|text| text.trim().to_string())
        .filter(|text| !text.is_empty())
        .unwrap_or_else(|| "unreadable".to_string());
    format!(
        "perf_event_open rejected the event for pid {pid} (EINVAL, errno 22, period {period} ns, stack {stack} bytes). kernel.perf_event_max_sample_rate is {rate}. A very short interval can exceed that rate. anyprof does not change the sysctl."
    )
}

fn read_sysctl(path: &str) -> Option<i32> {
    let text = std::fs::read_to_string(path).ok()?;
    text.trim().parse().ok()
}

fn target_uid(pid: u32) -> Option<u32> {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    for line in status.lines() {
        let Some(rest) = line.strip_prefix("Uid:") else {
            continue;
        };
        return rest.split_whitespace().next()?.parse().ok();
    }
    None
}

fn page_size() -> usize {
    let n = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if n <= 0 { 4096 } else { n as usize }
}

fn errno_now() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

fn ioctl_req(fd: i32, request: libc::Ioctl) -> bool {
    // SAFETY: `PERF_EVENT_IOC_ENABLE` / `DISABLE` take no payload. The third
    // argument is ignored for these `_IO` requests. `request` is `libc::Ioctl`,
    // so the same call type-checks for glibc (`c_ulong`) and musl (`c_int`).
    unsafe { libc::ioctl(fd, request, 0) == 0 }
}

fn wait_until(deadline: Instant, opts: &RecordOptions, session_stop: &anyprof_core::StopGate) {
    while Instant::now() < deadline {
        if stop_requested(opts, session_stop) {
            return;
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return;
        }
        std::thread::sleep(remaining.min(Duration::from_millis(20)));
    }
}

fn poll_events(
    events: &mut [Mapped],
    deadline: Instant,
    opts: &RecordOptions,
    session_stop: &anyprof_core::StopGate,
) {
    let mut pollfds: Vec<libc::pollfd> = Vec::with_capacity(events.len());
    let mut indices: Vec<usize> = Vec::with_capacity(events.len());
    while Instant::now() < deadline {
        if stop_requested(opts, session_stop) {
            return;
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return;
        }
        pollfds.clear();
        indices.clear();
        for (idx, event) in events.iter().enumerate() {
            if event.fd >= 0 && !event.hup {
                pollfds.push(libc::pollfd {
                    fd: event.fd,
                    events: libc::POLLIN,
                    revents: 0,
                });
                indices.push(idx);
            }
        }
        if pollfds.is_empty() {
            std::thread::sleep(remaining.min(Duration::from_millis(20)));
            continue;
        }
        let slice = remaining.min(Duration::from_millis(20));
        let timeout_ms = i32::try_from(slice.as_millis().max(1)).unwrap_or(20);
        // SAFETY: `pollfds` points to `pollfds.len()` valid entries for the call.
        let ready = unsafe {
            libc::poll(
                pollfds.as_mut_ptr(),
                pollfds.len() as libc::nfds_t,
                timeout_ms,
            )
        };
        if ready > 0 {
            let mut wake_for_drain = false;
            for (pfd, &idx) in pollfds.iter().zip(indices.iter()) {
                if pfd.revents & libc::POLLIN != 0 {
                    wake_for_drain = true;
                }
                if pfd.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) != 0 {
                    events[idx].hup = true;
                    wake_for_drain = true;
                }
            }
            if wake_for_drain {
                return;
            }
        } else if ready < 0 && errno_now() != libc::EINTR {
            std::thread::sleep(slice);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        LinuxUnwindCache, LinuxUnwinder, SampleContext, assemble_addresses, assemble_addresses_with,
    };
    use crate::java::tests::SyntheticJavaFixture;
    use crate::perf_parse::{CONTEXT_KERNEL, CONTEXT_USER, ParsedSample};
    use crate::python::CountedStack;

    fn native_stack(sample: &ParsedSample, include_kernel: bool) -> (Vec<u64>, u16) {
        let unwinder = LinuxUnwinder::new();
        let mut unwind_cache = LinuxUnwindCache::new();
        let mut ctx = SampleContext {
            pid: sample.pid,
            include_kernel,
            go_images: &[],
            python: &None,
            java: &None,
            unwinder: &unwinder,
            unwind_cache: &mut unwind_cache,
        };
        match assemble_addresses(sample, &mut ctx).expect("frames") {
            CountedStack::Addresses { frames, kernel_len } => (frames, kernel_len),
            CountedStack::Python { .. } => panic!("a synthetic sample is not Python"),
            CountedStack::Java { .. } => panic!("a synthetic sample is not Java"),
        }
    }

    #[test]
    fn java_frames_unwind_from_copied_stack_when_live_stack_is_overwritten() {
        let fixture = SyntheticJavaFixture::two_compiled_frames();
        let sp = 0x7fff_0000_1000u64;
        let sample = ParsedSample {
            ip: fixture.leaf_pc,
            pid: 9,
            tid: 9,
            time: None,
            callchain: vec![fixture.leaf_pc],
            user_ip: Some(fixture.leaf_pc),
            user_sp: Some(sp),
            user_fp: Some(sp + 16),
            user_lr: None,
            stack: fixture.build_copied_stack(sp),
        };
        let mut dirty_live_read = |addr: u64, buf: &mut [u8]| {
            if fixture.read_metadata(addr, buf) {
                true
            } else {
                buf.fill(0xaa);
                true
            }
        };
        let unwinder = LinuxUnwinder::new();
        let mut unwind_cache = LinuxUnwindCache::new();
        let mut ctx = SampleContext {
            pid: sample.pid,
            include_kernel: false,
            go_images: &[],
            python: &None,
            java: &fixture.vm,
            unwinder: &unwinder,
            unwind_cache: &mut unwind_cache,
        };
        let got =
            assemble_addresses_with(&sample, &mut ctx, &mut dirty_live_read).expect("java stack");
        assert_eq!(
            got,
            CountedStack::Java {
                kernel: Vec::new(),
                native: Vec::new(),
                frames: vec![
                    crate::java::JavaFrame::named("Leaf.work"),
                    crate::java::JavaFrame::named("Caller.entry"),
                ],
            }
        );

        let without_snapshot = ParsedSample {
            stack: Vec::new(),
            ..sample
        };
        let truncated = assemble_addresses_with(&without_snapshot, &mut ctx, &mut dirty_live_read)
            .expect("leaf-only java stack when snapshot is absent");
        assert_eq!(
            truncated,
            CountedStack::Java {
                kernel: Vec::new(),
                native: Vec::new(),
                frames: vec![crate::java::JavaFrame::named("Leaf.work")],
            }
        );
    }

    #[test]
    fn a_saved_frame_in_the_copy_is_kept() {
        let sp = 0x7fff_0000_1000u64;
        let next_fp = sp + 0x20;
        let ret = 0x5555_0000_1200u64;
        let mut stack = vec![0u8; 32];
        stack[0..8].copy_from_slice(&next_fp.to_le_bytes());
        stack[8..16].copy_from_slice(&ret.to_le_bytes());
        let sample = ParsedSample {
            ip: 0x5555_0000_1100,
            pid: 1,
            tid: 1,
            time: None,
            callchain: vec![0x5555_0000_1100],
            user_ip: Some(0x5555_0000_1100),
            user_sp: Some(sp),
            user_fp: Some(sp),
            user_lr: None,
            stack,
        };
        let (frames, kernel_len) = native_stack(&sample, false);
        assert_eq!(kernel_len, 0);
        assert_eq!(frames, vec![0x5555_0000_1100, ret]);
    }

    #[test]
    fn user_lr_supplies_the_caller_for_a_frameless_leaf() {
        let sample = ParsedSample {
            ip: 0x5555_0000_1100,
            pid: 1,
            tid: 1,
            time: None,
            callchain: vec![0x5555_0000_1100],
            user_ip: Some(0x5555_0000_1100),
            user_sp: Some(0x7fff_0000_1000),
            user_fp: Some(0x7fff_0000_2000),
            user_lr: Some(0x5555_0000_2200),
            stack: Vec::new(),
        };
        let (frames, kernel_len) = native_stack(&sample, false);
        assert_eq!(kernel_len, 0);
        assert_eq!(frames, vec![0x5555_0000_1100, 0x5555_0000_2200]);
    }

    #[test]
    fn kernel_and_user_sections_keep_separate_leaves() {
        let sample = ParsedSample {
            ip: 0xffff_ffff_8100_0100,
            pid: 4,
            tid: 4,
            time: None,
            callchain: vec![
                CONTEXT_KERNEL,
                0xffff_ffff_8100_0100,
                CONTEXT_USER,
                0x5555_0000_1100,
                0x5555_0000_1000,
            ],
            user_ip: Some(0x5555_0000_1100),
            user_sp: None,
            user_fp: None,
            user_lr: None,
            stack: Vec::new(),
        };
        let (frames, kernel_len) = native_stack(&sample, true);
        assert_eq!(kernel_len, 1);
        assert_eq!(
            frames,
            vec![0xffff_ffff_8100_0100, 0x5555_0000_1100, 0x5555_0000_1000]
        );
        let (frames, kernel_len) = native_stack(&sample, false);
        assert_eq!(kernel_len, 0);
        assert_eq!(frames, vec![0x5555_0000_1100, 0x5555_0000_1000]);
    }

    #[test]
    fn the_ring_asks_for_a_power_of_two() {
        assert_eq!(super::data_pages(Some(512), 4096), 8);
        assert_eq!(super::data_pages(Some(516), 4096), 8);
        assert_eq!(super::data_pages(None, 4096), 8);
        assert_eq!(super::data_pages(Some(1024), 4096), 16);
        assert_eq!(super::data_pages(Some(2048), 4096), 32);
        assert_eq!(super::data_pages(Some(32), 4096), 4);
        for kb in [32, 512, 516, 1024, 4096] {
            let pages = super::data_pages(Some(kb), 4096);
            assert!(pages.is_power_of_two(), "{kb} -> {pages}");
            assert_ne!(pages, 15, "{kb}");
            assert!((4..=32).contains(&pages), "{kb} -> {pages}");
        }
    }

    #[test]
    fn starttime_is_field_22_after_the_comm() {
        let stat = "12 (a) b) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 431672 0";
        assert_eq!(super::task_starttime(stat), Some(431672));
        let text = std::fs::read_to_string("/proc/self/stat").unwrap();
        assert!(super::task_starttime(&text).is_some_and(|start| start > 0));
    }

    #[test]
    fn an_exited_or_reused_tid_is_not_the_same_thread() {
        let live = [
            super::LiveThread { tid: 7, start: 100 },
            super::LiveThread { tid: 9, start: 200 },
        ];
        assert!(super::same_thread(7, 100, &live));
        assert!(
            !super::same_thread(7, 50, &live),
            "a reused tid has a new starttime"
        );
        assert!(
            !super::same_thread(8, 100, &live),
            "an exited tid is absent"
        );
    }
}
