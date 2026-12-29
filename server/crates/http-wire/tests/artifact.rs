use bytes::Bytes;
use http_body_util::BodyExt;
use setjoin_http_wire::artifact::{produce, stream, Ready};

#[tokio::test]
async fn failed_or_abandoned_buffered_artifacts_are_not_successful_downloads() {
    for (head, len) in [(false, 2048), (true, 2049)] {
        for report_error in [false, true] {
            let reply = stream(
                head,
                "application/zip",
                "attachment".into(),
                "https",
                "export".into(),
                move |mut writer| async move {
                    writer.write(Bytes::from(vec![1; len])).await.unwrap();
                    if report_error {
                        writer.fail("producer diagnostics".into()).await;
                    }
                },
            )
            .await;
            assert_eq!(reply.status(), 500);
            assert_eq!(reply.headers()["x-request-id"], "export");
            assert_eq!(reply.headers()["content-type"], "application/problem+json");
            assert!(!reply.headers().contains_key("content-disposition"));
            assert!(!reply.headers().contains_key("transfer-encoding"));
            let bytes = reply.into_body().collect().await.unwrap().to_bytes();
            let problem: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(problem["status"], 500);
            assert!(!problem.to_string().contains("producer diagnostics"));
        }
    }
}

#[tokio::test]
async fn streaming_requires_explicit_completion_after_the_last_chunk() {
    for report_error in [false, true] {
        let (ready, mut body) = produce(false, move |mut writer| async move {
            writer.write(Bytes::from(vec![1; 2048])).await.unwrap();
            writer.write(Bytes::from_static(b"x")).await.unwrap();
            if report_error {
                writer.fail("interrupted".into()).await;
            }
        })
        .await;
        assert!(matches!(ready, Ok(Ready::Stream)));
        for len in [2048, 1] {
            let frame = body.frame().await.unwrap().unwrap();
            assert_eq!(frame.data_ref().unwrap().len(), len);
        }
        assert!(body.frame().await.unwrap().is_err());
        assert!(body.frame().await.is_none());
    }
}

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
