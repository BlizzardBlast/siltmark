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

/// Compute numeric exit code enforcing precedence: `2 > 4 > 130 > 1 > 3 > 0`.
const fn exit_code_num(ctx: ExitContext) -> u8 {
    if ctx.invalid_args {
        EXIT_INVALID_ARGS
    } else if ctx.elevation_required {
        EXIT_ELEVATION_REQUIRED
    } else if ctx.cancelled {
        EXIT_INTERRUPTED
    } else if ctx.fatal {
        EXIT_FATAL
    } else if ctx.partial_failure {
        EXIT_PARTIAL
    } else {
        EXIT_SUCCESS
    }
}

/// Compute process exit code enforcing precedence: `2 > 4 > 130 > 1 > 3 > 0`.
pub fn determine_exit_code(ctx: ExitContext) -> ExitCode {
    ExitCode::from(exit_code_num(ctx))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_code_precedence_matches_contract() {
        assert_eq!(exit_code_num(ExitContext::default()), EXIT_SUCCESS);
        assert_eq!(
            exit_code_num(ExitContext {
                partial_failure: true,
                ..ExitContext::default()
            }),
            EXIT_PARTIAL
        );
        assert_eq!(
            exit_code_num(ExitContext {
                fatal: true,
                partial_failure: true,
                ..ExitContext::default()
            }),
            EXIT_FATAL
        );
        assert_eq!(
            exit_code_num(ExitContext {
                cancelled: true,
                fatal: true,
                partial_failure: true,
                ..ExitContext::default()
            }),
            EXIT_INTERRUPTED
        );
        assert_eq!(
            exit_code_num(ExitContext {
                elevation_required: true,
                cancelled: true,
                fatal: true,
                partial_failure: true,
                ..ExitContext::default()
            }),
            EXIT_ELEVATION_REQUIRED
        );
        assert_eq!(
            exit_code_num(ExitContext {
                invalid_args: true,
                elevation_required: true,
                cancelled: true,
                fatal: true,
                partial_failure: true,
            }),
            EXIT_INVALID_ARGS
        );
    }
}
