# The build server: everything `publish` needs, and nothing else. It runs as a
# normal user and publishes no ports. Today it runs in Docker on a PC to rehearse;
# later the same image runs on the real server.
FROM node:24-bookworm AS node
FROM golang:1.26-bookworm

# Node and npm (for Wrangler, which deploys to Cloudflare Pages) from the official image.
COPY --from=node /usr/local/bin/node /usr/local/bin/node
COPY --from=node /usr/local/lib/node_modules /usr/local/lib/node_modules
RUN ln -s ../lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm \
 && ln -s ../lib/node_modules/npm/bin/npx-cli.js /usr/local/bin/npx

RUN apt-get update \
 && apt-get install -y --no-install-recommends curl git ca-certificates openssh-client libicu72 libkrb5-3 zlib1g \
 && rm -rf /var/lib/apt/lists/*

# The GitHub Actions runner. It only calls out to GitHub; nothing calls in.
# RUNNER_VERSION: the release number from https://github.com/actions/runner/releases
# TARGETARCH is set by the builder (amd64 on a PC, often arm64 on Oracle's free machines).
ARG RUNNER_VERSION
ARG TARGETARCH
RUN test -n "$RUNNER_VERSION" || (echo "build with --build-arg RUNNER_VERSION=<number>" && exit 1)
RUN useradd --create-home --shell /bin/bash builder \
 && mkdir -p /opt/runner /state /pages && chown builder:builder /opt/runner /state /pages
USER builder
WORKDIR /opt/runner
RUN case "${TARGETARCH:-amd64}" in amd64) A=x64;; arm64) A=arm64;; *) echo "unsupported architecture ${TARGETARCH}"; exit 1;; esac \
 && curl -fsSL -o runner.tgz "https://github.com/actions/runner/releases/download/v${RUNNER_VERSION}/actions-runner-linux-${A}-${RUNNER_VERSION}.tar.gz" \
 && tar xzf runner.tgz && rm runner.tgz

COPY --chown=builder:builder entrypoint.sh secrets.sh rehearsal-deploy.sh /opt/
ENV PUBLISH_STATE=/state GOFLAGS=-buildvcs=false
VOLUME /state
ENTRYPOINT ["/bin/bash", "/opt/entrypoint.sh"]
