use std::process::ExitCode;

pub const EXIT_SUCCESS: u8 = 0;
pub const EXIT_FATAL: u8 = 1;
pub const EXIT_INVALID_ARGS: u8 = 2;
pub const EXIT_PARTIAL: u8 = 3;
pub const EXIT_ELEVATION_REQUIRED: u8 = 4;
pub const EXIT_INTERRUPTED: u8 = 130;

#[derive(Debug, Clone, Copy, Default)]
#[allow(clippy::struct_excessive_bools)]
pub struct ExitContext {
    pub invalid_args: bool,
    pub elevation_required: bool,
    pub cancelled: bool,
    pub fatal: bool,
    pub partial_failure: bool,
}

/// Compute process exit code enforcing precedence: `2 > 4 > 130 > 1 > 3 > 0`.
pub fn determine_exit_code(ctx: ExitContext) -> ExitCode {
    if ctx.invalid_args {
        ExitCode::from(EXIT_INVALID_ARGS)
    } else if ctx.elevation_required {
        ExitCode::from(EXIT_ELEVATION_REQUIRED)
    } else if ctx.cancelled {
        ExitCode::from(EXIT_INTERRUPTED)
    } else if ctx.fatal {
        ExitCode::from(EXIT_FATAL)
    } else if ctx.partial_failure {
        ExitCode::from(EXIT_PARTIAL)
    } else {
        ExitCode::from(EXIT_SUCCESS)
    }
}
