FROM rust:1-bookworm AS build
WORKDIR /app
ARG APP_VERSION=
COPY Cargo.toml Cargo.lock build.rs policy.example.yaml ./
COPY src src
COPY migrations migrations
COPY design design
COPY templates templates
RUN cargo build --locked --release

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates libssl3 && rm -rf /var/lib/apt/lists/* && install -d -o 65532 -g 65532 /data
COPY --from=build /app/target/release/pocket-id-elevator /usr/local/bin/
ENV BIND=0.0.0.0:8080 POLICY=/config/policy.yaml DATABASE_URL=sqlite:///data/elevator.db?mode=rwc
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/pocket-id-elevator"]
