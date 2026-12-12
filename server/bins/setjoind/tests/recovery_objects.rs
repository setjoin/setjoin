//! Recovery-specific object expectations. General S3 assertions live with uploads.
use crate::common::BoxError;
pub use crate::f16_storage::{Op, Storage};
impl Storage {
    pub fn committed(&self, chunk: &str, canonical: &str) -> Result<(), BoxError> {
        let stage = self.temp_key("tmp/blob-upload/")?;
        let mut expected = vec![
            Op::Read(chunk.into()),
            Op::Put(stage.clone(), "message/rfc822".into(), b"x".to_vec()),
            Op::Put(canonical.into(), "message/rfc822".into(), b"x".to_vec()),
        ];
        self.expect_cleanup(&mut expected, &stage, true)?;
        expected.push(Op::Delete(chunk.into()));
        self.check(&expected, Some((canonical, b"x")))
    }
}
