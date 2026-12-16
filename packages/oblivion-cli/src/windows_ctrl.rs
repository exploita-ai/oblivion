//! Ctrl-C and Ctrl-Break during a copy to a local file, or while a launch
//! waits for its Safe: they raise that work's stop flag, so a copy ends at its
//! next read and removes its unfinished file, and a launch closes the Safe it
//! opened, instead of ending the process with either left behind.
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use windows_sys::Win32::System::Console::{CTRL_BREAK_EVENT, CTRL_C_EVENT, SetConsoleCtrlHandler};

/// The stop flag of the copy that is running, for Ctrl-C to raise.
static EXPORT_STOP: Mutex<Option<Arc<AtomicBool>>> = Mutex::new(None);

/// Windows runs console handlers on their own thread, so a lock is safe here.
unsafe extern "system" fn stop_export(event: u32) -> i32 {
    if !matches!(event, CTRL_C_EVENT | CTRL_BREAK_EVENT) {
        return 0;
    }
    match EXPORT_STOP.lock().ok().and_then(|stop| stop.clone()) {
        Some(stop) => {
            stop.store(true, Ordering::Release);
            1
        }
        None => 0,
    }
}

/// While it lives, Ctrl-C stops the copy instead of ending the process, so
/// the unfinished hidden file is removed. Without a console it does nothing.
pub(crate) struct CtrlStop(bool);
impl CtrlStop {
    pub(crate) fn install(stop: &Arc<AtomicBool>) -> Self {
        let Ok(mut current) = EXPORT_STOP.lock() else {
            return Self(false);
        };
        *current = Some(Arc::clone(stop));
        Self(unsafe { SetConsoleCtrlHandler(Some(stop_export), 1) } != 0)
    }
}
impl Drop for CtrlStop {
    fn drop(&mut self) {
        if self.0 {
            unsafe { SetConsoleCtrlHandler(Some(stop_export), 0) };
        }
        if let Ok(mut current) = EXPORT_STOP.lock() {
            *current = None;
        }
    }
}
