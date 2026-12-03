FROM scratch
COPY shuttle /shuttle-bay-relay
COPY ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
USER 65532:65532
ENTRYPOINT ["/shuttle-bay-relay"]
