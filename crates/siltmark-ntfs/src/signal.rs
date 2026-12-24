use std::sync::OnceLock;

use siltmark_core::{CancellationToken, ScanError};
use windows::Win32::System::Console::{CTRL_BREAK_EVENT, CTRL_C_EVENT, SetConsoleCtrlHandler};
use windows::core::BOOL;

static CANCEL_TOKEN: OnceLock<CancellationToken> = OnceLock::new();

extern "system" fn console_ctrl_handler(ctrl_type: u32) -> BOOL {
    if ctrl_type == CTRL_C_EVENT || ctrl_type == CTRL_BREAK_EVENT {
        if let Some(token) = CANCEL_TOKEN.get() {
            token.cancel();
        }
        return BOOL(1);
    }
    BOOL(0)
}

/// Install a lightweight Win32 `SetConsoleCtrlHandler` hook that sets `token` on Ctrl-C / Ctrl-Break.
pub fn install_ctrlc_handler(token: CancellationToken) -> Result<(), ScanError> {
    if CANCEL_TOKEN.set(token).is_err() {
        return Ok(());
    }
    #[allow(unsafe_code)]
    // SAFETY: `console_ctrl_handler` is a valid `extern "system"` callback matching `PHANDLER_ROUTINE`.
    unsafe { SetConsoleCtrlHandler(Some(console_ctrl_handler), true) }
        .map_err(|e| ScanError::SignalHandler(e.to_string()))
}
