# syntax=docker/dockerfile:1
FROM node:24.22.1-bookworm-slim@sha256:be8204d4bd327363357f532187b752ff62759c31bedf98e9e18fc08c9cbd605c AS frontend-build
RUN --mount=type=bind,source=web/frontend,target=/input,readonly \
    --mount=type=cache,target=/root/.npm \
    --mount=type=secret,id=kohmar_build_ca \
    work=$(mktemp -d) \
    && cp -a /input/. "$work" \
    && cd "$work" \
    && test "$(node --version)" = "v$(cat .node-version)" \
    && if test -f /run/secrets/kohmar_build_ca; then export NODE_EXTRA_CA_CERTS=/run/secrets/kohmar_build_ca; fi \
    && npm ci \
    && npm run build \
    && mv dist /frontend-dist \
    && rm -rf "$work"

FROM gradle:9.9.3-jdk25-noble@sha256:4de4eebdeeaa58e2205e7705caa5260132b246b08ec70f3b154040e0c9a5a59e AS server-build
USER root
ENV GRADLE_USER_HOME=/root/.gradle
RUN --mount=type=bind,source=web/server,target=/input,readonly \
    --mount=type=cache,id=kohmar-web-gradle,target=/root/.gradle,sharing=locked \
    --mount=type=secret,id=kohmar_build_ca \
    --mount=type=secret,id=kohmar_gradle_properties \
    work=$(mktemp -d) \
    && cp -a /input/. "$work" \
    && cd "$work" \
    && if test -f /run/secrets/kohmar_gradle_properties; then \
         install -m 0600 /run/secrets/kohmar_gradle_properties gradle.properties; \
       fi \
    && if test -f /run/secrets/kohmar_build_ca; then \
         cp -L "$JAVA_HOME/lib/security/cacerts" "$work/cacerts" \
         && keytool -importcert -noprompt -trustcacerts -storepass changeit -keystore "$work/cacerts" \
            -alias kohmar-build-ca -file /run/secrets/kohmar_build_ca \
         && export JAVA_TOOL_OPTIONS="${JAVA_TOOL_OPTIONS:+$JAVA_TOOL_OPTIONS }-Djavax.net.ssl.trustStore=$work/cacerts"; \
       fi \
    && gradle --no-daemon --build-cache bootJar \
    && java -Djarmode=tools -jar build/libs/kohmar-web-1.0.0.jar extract --layers \
      --destination /layers --application-filename app.jar \
    && rm -rf "$work"

FROM ubuntu:24.04@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09 AS evaluator-build
RUN --mount=type=bind,source=.,target=/src,readonly \
    apt-get update \
    && apt-get install -y --no-install-recommends cmake g++-14 ninja-build qt6-base-dev \
    && rm -rf /var/lib/apt/lists/* \
    && cmake -S /src/ADS -B /build -G Ninja -DCMAKE_BUILD_TYPE=Release -DCMAKE_CXX_COMPILER=g++-14 \
      -DKOHMAR_BUILD_EVAL=ON -DKOHMAR_BUILD_DRVCTL=OFF \
      -DCMAKE_DISABLE_FIND_PACKAGE_Qt6Gui=ON -DCMAKE_DISABLE_FIND_PACKAGE_Qt6Widgets=ON \
    && cmake --build /build --target ads_eval --parallel 2

FROM eclipse-temurin:25-jre-noble@sha256:e1f573688f5faf6da5726c0edc3a52bfd8b160f512532ba3aa5a37a79d5c9ffb AS application
RUN --mount=type=bind,from=server-build,source=/layers,target=/layers \
    --mount=type=bind,from=frontend-build,source=/frontend-dist,target=/frontend \
    --mount=type=bind,from=evaluator-build,source=/build,target=/evaluation \
    --mount=type=bind,source=.,target=/src,readonly \
    apt-get update \
    && apt-get install -y --no-install-recommends curl libqt6core6t64 procps python3 util-linux \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 kohmar \
    && useradd --uid 10001 --gid kohmar --no-create-home --shell /usr/sbin/nologin kohmar \
    && install -d -m 0700 -o kohmar -g kohmar /var/lib/kohmar-web \
    && install -d /opt/kohmar-web/bin /opt/kohmar-web/dist /opt/kohmar-web/tools /opt/kohmar-web/profile \
    && for layer in dependencies spring-boot-loader snapshot-dependencies application; do \
         cp -a "/layers/$layer/." /opt/kohmar-web/; \
       done \
    && cp -a /frontend/. /opt/kohmar-web/dist/ \
    && install -m 0755 /evaluation/ads_eval /opt/kohmar-web/bin/ads_eval \
    && cp -a /evaluation/ads-tools/. /opt/kohmar-web/tools/ \
    && cp /src/ADS/assets/ads.settings /src/ADS/assets/*.samples /opt/kohmar-web/profile/ \
    && cp /src/web/packaging/docker.properties /opt/kohmar-web/docker.properties \
    && chmod -R a+rX /opt/kohmar-web
WORKDIR /opt/kohmar-web
USER 10001:10001
EXPOSE 9443
ENTRYPOINT ["java", "-XX:ActiveProcessorCount=2", "-jar", "/opt/kohmar-web/app.jar", "--spring.config.additional-location=file:/opt/kohmar-web/docker.properties"]

FROM application AS research
USER root
RUN apt-get update \
    && apt-get install -y --no-install-recommends binutils openssl \
    && rm -rf /var/lib/apt/lists/*
USER 10001:10001

FROM application AS production
