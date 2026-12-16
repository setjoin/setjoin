use bytes::Bytes;
use http_body_util::BodyExt;
use setjoin_http_wire::artifact::{produce, Ready};

#[tokio::test]
async fn only_overflow_streams_and_head_still_drains_the_producer() {
    for head in [false, true] {
        for len in [2048, 2049] {
            let (ready, stream) = produce(head, move |mut writer| async move {
                writer.write(Bytes::from(vec![1; 2048])).await.unwrap();
                if len > 2048 {
                    writer.write(Bytes::from_static(&[2])).await.unwrap();
                }
                writer.finish();
            })
            .await;
            match ready.unwrap() {
                Ready::Full(bytes) => {
                    assert_eq!(len, 2048);
                    assert_eq!(bytes, vec![1; 2048]);
                }
                Ready::Stream => {
                    assert_eq!(len, 2049);
                    let bytes = stream.collect().await.unwrap().to_bytes();
                    if head {
                        assert!(bytes.is_empty())
                    } else {
                        assert_eq!(&bytes[..2048], &vec![1; 2048]);
                        assert_eq!(bytes[2048], 2);
                    }
                }
                Ready::Error(err) => panic!("{err}"),
            }
        }
    }
}
