// SPDX-License-Identifier: MIT

mod add;
mod cli;
mod show;

use std::future::Future;

use nl_macsec::{NlMacSecError, NlMacSecErrorKind};

pub(crate) use self::cli::MacsecCommand;

const INCOMPLETE_DUMP_ATTEMPTS: usize = 4;

/// Kernel MACsec dumps use a global generation counter, so creating or
/// deleting a MACsec device in another network namespace can mark a dump as
/// interrupted even though its contents are consistent. Retry incomplete
/// dumps instead of failing the command.
pub(crate) async fn retry_incomplete_dump<T, F, Fut>(
    mut op: F,
) -> Result<T, NlMacSecError>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T, NlMacSecError>>,
{
    let mut attempts = 1;
    loop {
        match op().await {
            Err(err)
                if err.kind() == NlMacSecErrorKind::IncompleteDump
                    && attempts < INCOMPLETE_DUMP_ATTEMPTS =>
            {
                attempts += 1;
            }
            result => return result,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn retry_incomplete_dump_retries_transient_failure() {
        let mut attempts = 0;
        let result = retry_incomplete_dump(|| {
            attempts += 1;
            let attempt = attempts;
            async move {
                if attempt < 3 {
                    Err(NlMacSecError::new(
                        NlMacSecErrorKind::IncompleteDump,
                        "incomplete",
                    ))
                } else {
                    Ok(())
                }
            }
        })
        .await;

        assert!(result.is_ok());
        assert_eq!(attempts, 3);
    }

    #[tokio::test]
    async fn retry_incomplete_dump_stops_on_other_error() {
        let mut attempts = 0;
        let err = retry_incomplete_dump(|| {
            attempts += 1;
            async {
                Err::<(), _>(NlMacSecError::new(
                    NlMacSecErrorKind::KernelError,
                    "kernel error",
                ))
            }
        })
        .await
        .unwrap_err();

        assert_eq!(attempts, 1);
        assert_eq!(err.kind(), NlMacSecErrorKind::KernelError);
    }

    #[tokio::test]
    async fn retry_incomplete_dump_gives_up() {
        let mut attempts = 0;
        let err = retry_incomplete_dump(|| {
            attempts += 1;
            async {
                Err::<(), _>(NlMacSecError::new(
                    NlMacSecErrorKind::IncompleteDump,
                    "incomplete",
                ))
            }
        })
        .await
        .unwrap_err();

        assert_eq!(attempts, INCOMPLETE_DUMP_ATTEMPTS);
        assert_eq!(err.kind(), NlMacSecErrorKind::IncompleteDump);
    }
}
