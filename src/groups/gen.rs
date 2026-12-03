//! The group generation (src/space/repo.rs `GroupGuard`): checks made on a
//! snapshot hold if the generation hasn't moved when the worker runs the op.

use vlatproto::xrpc::XrpcError;

/// The generation in `snap` (0 before any change).
pub async fn read(snap: &slatedb::DbSnapshot, group: &str) -> Result<u64, XrpcError> {
    crate::space::repo::read_group_gen(snap, group).await.map_err(XrpcError::from_err)
}
