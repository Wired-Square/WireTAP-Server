use std::error::Error;
use std::fmt;

use crate::schema::db_error_detail;

/// What failed, over the error that stopped it, for the gateway's log.
#[derive(Debug)]
pub struct Failure {
    message: String,
    source: Option<Box<dyn Error + Send + Sync>>,
}

impl Failure {
    /// Of a server's error only its severity and message are kept: its detail
    /// can quote the row it refused.
    pub fn new(message: String, source: impl Into<Box<dyn Error + Send + Sync>>) -> Self {
        let source = source.into();
        let server = source
            .downcast_ref::<tokio_postgres::Error>()
            .filter(|e| e.as_db_error().is_some())
            .map(db_error_detail);
        Self {
            message,
            source: Some(server.map_or(source, Into::into)),
        }
    }
}

impl From<String> for Failure {
    fn from(message: String) -> Self {
        Self {
            message,
            source: None,
        }
    }
}

impl From<Failure> for String {
    fn from(failure: Failure) -> Self {
        failure.message
    }
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl Error for Failure {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(self.source.as_deref()?)
    }
}

#[cfg(test)]
mod tests {
    use wslib_error::Chain;

    use super::*;
    use crate::db::tests::live_databases;

    #[tokio::test]
    #[ignore = "needs TimescaleDB; see live_databases"]
    async fn a_failure_keeps_the_servers_words_and_not_the_row_it_refused() {
        let client = live_databases(true).connect_raw("postgres").await.unwrap();
        let refused = client
            .batch_execute(
                "CREATE TEMP TABLE kept (secret text, needed int NOT NULL);
                 INSERT INTO kept VALUES ('hunter2', NULL)",
            )
            .await
            .unwrap_err();
        assert!(Chain::new(&refused).to_string().contains("hunter2"));

        let failure = Failure::new("could not keep it".into(), refused);
        assert_eq!(
            Chain::new(&failure).to_string(),
            "could not keep it: ERROR: null value in column \"needed\" of relation \"kept\" \
             violates not-null constraint"
        );
        assert!(!format!("{failure:?}").contains("hunter2"));
    }
}
