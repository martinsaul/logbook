# Logbook: one static binary on distroless. The editor bundle is prebuilt and
# committed (internal/admin/static/editor.js), so no Node in the image build.
FROM golang:1.26-alpine@sha256:4d2cf55d41880773be5cf6ad35fbdd53d3555d44e476a7892594482eac973bbe AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /logbook ./cmd/logbook
# A fresh named volume copies /data ownership from the image: make it nonroot.
RUN mkdir /data

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=build /logbook /logbook
COPY --from=build --chown=65532:65532 /data /data
USER nonroot:nonroot
VOLUME /data
EXPOSE 8080 8081
ENV LOGBOOK_DATA=/data
ENTRYPOINT ["/logbook"]
