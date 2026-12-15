# syntax=docker/dockerfile:1
# All benchmark jobs triggered by `bench.yml` run within this image. 
# It's based off the nightly release image, but it has BorrowSanitizer
# rebuilt from a particular commit being benchmarked. A version of this
# container is built once per each commit and target. This save considerable
# time in benchmarking. Otherwise, every one of the >100 runs would need
# to rebuild our toolchain. 
ARG BASE=ghcr.io/borrowsanitizer/borsan:latest
FROM ${BASE}

RUN --mount=type=bind,target=/bsan,rw \
    cd /bsan \
    && ./xb install \
    && rustup default borsan \
    && rm -rf /root/.cargo/registry /root/.cargo/git
RUN cargo borsan setup