# Build with only the authenticated signed payload as the context.
ARG RUNTIME_SHA256
FROM ghcr.io/setjoin/runtime@sha256:${RUNTIME_SHA256}
COPY --chown=0:0 . /candidate/
ENTRYPOINT ["/candidate/mailctl"]
CMD ["package", "verify", "--package", "/candidate", "--json"]
