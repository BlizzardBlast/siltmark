use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use siltmark_core::{CancellationToken, ScanError};
use windows::Win32::System::Console::{CTRL_BREAK_EVENT, CTRL_C_EVENT, SetConsoleCtrlHandler};
use windows::core::BOOL;

static CANCEL_TOKEN: Mutex<Option<CancellationToken>> = Mutex::new(None);
static REGISTER_LOCK: Mutex<()> = Mutex::new(());
static HANDLER_INSTALLED: AtomicBool = AtomicBool::new(false);

extern "system" fn console_ctrl_handler(ctrl_type: u32) -> BOOL {
    if ctrl_type == CTRL_C_EVENT || ctrl_type == CTRL_BREAK_EVENT {
        let guard = CANCEL_TOKEN
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(token) = guard.as_ref() {
            token.cancel();
        }
        return BOOL(1);
    }
    BOOL(0)
}

/// Install a lightweight Win32 `SetConsoleCtrlHandler` hook that sets `token` on Ctrl-C / Ctrl-Break.
///
/// Updates the active cancellation token on repeated calls and retries Win32 registration if a
/// previous attempt failed.
pub fn install_ctrlc_handler(token: CancellationToken) -> Result<(), ScanError> {
    let _reg_guard = REGISTER_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let prev = {
        let mut slot = CANCEL_TOKEN
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        slot.replace(token)
    };
    if !HANDLER_INSTALLED.load(Ordering::Acquire) {
        #[allow(unsafe_code)]
        // SAFETY: `console_ctrl_handler` is a valid `extern "system"` callback matching `PHANDLER_ROUTINE`.
        if let Err(err) = unsafe { SetConsoleCtrlHandler(Some(console_ctrl_handler), true) } {
            let mut slot = CANCEL_TOKEN
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *slot = prev;
            return Err(ScanError::SignalHandler(err.to_string()));
        }
        HANDLER_INSTALLED.store(true, Ordering::Release);
    }
    Ok(())
}
