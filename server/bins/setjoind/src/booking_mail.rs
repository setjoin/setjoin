//! Gateway `ObjectStore` + `WorkerPool` adapters over `setjoin_calendar::booking_mail`.
use crate::recovery_worker::ObjectStore;
use setjoin_calendar::booking_mail::{self, BookingMailObjectStore, BookingMailQueue, BoxFuture};
pub use setjoin_calendar::booking_mail::{
    invite, sha256_hex, system_mime, token, valid_address, Invite,
};
use setjoin_pg::{Type, WorkerPool};

pub(crate) struct GatewayBookingStore<'a>(pub &'a dyn ObjectStore);

impl BookingMailObjectStore for GatewayBookingStore<'_> {
    fn put<'a>(
        &'a self,
        key: &'a str,
        body: &'a [u8],
        content_type: &'a str,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move { self.0.put(key, body, content_type).await })
    }
}

pub(crate) struct GatewayBookingQueue(pub WorkerPool);

impl BookingMailQueue for GatewayBookingQueue {
    fn enqueue_outbound<'a>(
        &'a self,
        message: &'a str,
        from: &'a str,
        to: &'a [String],
        key: &'a str,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            let mut tx = self.0.begin_read_write().await.map_err(|e| e.message)?;
            let to = to.to_vec();
            let res = tx
                .query(
                    "INSERT INTO outbound_queue (message_id, from_addr, rcpt_addrs, raw_ref, status) \
                     VALUES ($1, $2, $3, $4, 'pending') RETURNING id",
                    &[
                        (&message, Type::TEXT),
                        (&from, Type::TEXT),
                        (&to, Type::TEXT_ARRAY),
                        (&key, Type::TEXT),
                    ],
                )
                .await;
            match res {
                Ok(_) => tx.commit().await.map_err(|e| e.message),
                Err(err) => {
                    let _ = tx.rollback().await;
                    Err(err.message)
                }
            }
        })
    }
}

pub(crate) async fn put(store: &dyn ObjectStore, key: &str, mime: &str) -> Result<(), String> {
    booking_mail::put(&GatewayBookingStore(store), key, mime).await
}
