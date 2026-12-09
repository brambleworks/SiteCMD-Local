//! Cooperative termination for the standalone audit command.

use sitecmd_engine_host::Interrupt;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};

static INTERRUPTED: AtomicBool = AtomicBool::new(false);
static FIRST_SIGNAL: AtomicI32 = AtomicI32::new(0);

extern "C" fn on_interrupt(signal: libc::c_int) {
    let _ = FIRST_SIGNAL.compare_exchange(0, signal, Ordering::Release, Ordering::Acquire);
    INTERRUPTED.store(true, Ordering::Release);
}

/// Cancel on the first delivery of each handled signal and preserve inherited ignores.
pub fn install() -> std::io::Result<Interrupt> {
    // SAFETY: sigaction is initialized before registration, and the handler only stores to an atomic.
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = on_interrupt as *const () as libc::sighandler_t;
        action.sa_flags = libc::SA_RESETHAND;
        libc::sigemptyset(&mut action.sa_mask);
        for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
            let mut inherited: libc::sigaction = std::mem::zeroed();
            if libc::sigaction(signal, std::ptr::null(), &mut inherited) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            if inherited.sa_sigaction != libc::SIG_IGN
                && libc::sigaction(signal, &action, std::ptr::null_mut()) != 0
            {
                return Err(std::io::Error::last_os_error());
            }
        }
    }
    Ok(Interrupt::with_signal_flag(&INTERRUPTED))
}

pub fn reraise_received_signal() {
    if INTERRUPTED.load(Ordering::Acquire) {
        let signal = FIRST_SIGNAL.load(Ordering::Relaxed);
        // SAFETY: The one-shot handler has already restored the default action for this signal.
        unsafe { libc::raise(signal) };
    }
}
