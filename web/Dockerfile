# syntax=docker/dockerfile:1
FROM node:24.22.1-bookworm-slim AS frontend-build
WORKDIR /src/web/frontend
COPY web/frontend/package.json web/frontend/package-lock.json web/frontend/.node-version ./
RUN test "$(node --version)" = "v$(cat .node-version)"
RUN --mount=type=cache,target=/root/.npm npm ci
COPY web/frontend/index.html web/frontend/tsconfig.json web/frontend/vite.config.ts ./
COPY web/frontend/src/ src/
RUN npm run build

FROM eclipse-temurin:25-jdk-noble AS server-build
WORKDIR /src/web/server
COPY web/server/gradlew web/server/settings.gradle web/server/build.gradle ./
COPY web/server/gradle/ gradle/
RUN --mount=type=cache,id=kohmar-web-gradle,target=/root/.gradle,sharing=locked \
    ./gradlew --no-daemon resolveContainerDependencies
COPY web/server/src/main/ src/main/
RUN --mount=type=cache,id=kohmar-web-gradle,target=/root/.gradle,sharing=locked \
    ./gradlew --no-daemon --build-cache bootJar
RUN java -Djarmode=tools -jar build/libs/kohmar-web-1.0.0.jar extract --layers \
    --destination /layers --application-filename app.jar

FROM ubuntu:24.04 AS evaluator-build
RUN apt-get update \
    && apt-get install -y --no-install-recommends cmake g++-14 ninja-build qt6-base-dev \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY cmake/ cmake/
COPY config.h ./
COPY ADS/ ADS/
COPY Application/ Application/
COPY Capture/ Capture/
COPY Detection/ Detection/
COPY KernelAbi/ KernelAbi/
COPY Platform/ Platform/
COPY Policy/ Policy/
COPY PST/ PST/
COPY Runtime/ Runtime/
COPY SOM/ SOM/
COPY drvctl/ drvctl/
COPY tools/benchmark_pcap.py tools/dataset_evaluation.py tools/
RUN cmake -S ADS -B /build -G Ninja -DCMAKE_BUILD_TYPE=Release -DCMAKE_CXX_COMPILER=g++-14 \
      -DKOHMAR_BUILD_EVAL=ON -DKOHMAR_BUILD_DRVCTL=OFF \
      -DCMAKE_DISABLE_FIND_PACKAGE_Qt6Gui=ON -DCMAKE_DISABLE_FIND_PACKAGE_Qt6Widgets=ON \
    && cmake --build /build --target ads_eval --parallel 2

FROM eclipse-temurin:25-jre-noble
RUN apt-get update \
    && apt-get install -y --no-install-recommends curl libqt6core6t64 procps python3 util-linux \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 kohmar \
    && useradd --uid 10001 --gid kohmar --no-create-home --shell /usr/sbin/nologin kohmar \
    && install -d -m 0700 -o kohmar -g kohmar /var/lib/kohmar-web
WORKDIR /opt/kohmar-web
COPY --link --from=server-build /layers/dependencies/ ./
COPY --link --from=server-build /layers/spring-boot-loader/ ./
COPY --link --from=server-build /layers/snapshot-dependencies/ ./
COPY --link --from=server-build /layers/application/ ./
COPY --from=frontend-build /src/web/frontend/dist/ dist/
COPY --from=evaluator-build /build/ads_eval bin/ads_eval
COPY --from=evaluator-build /build/ads-tools/ tools/
COPY ADS/assets/ads.settings ADS/assets/*.samples profile/
COPY web/packaging/docker.properties docker.properties
USER 10001:10001
EXPOSE 9443
ENTRYPOINT ["java", "-XX:ActiveProcessorCount=2", "-jar", "/opt/kohmar-web/app.jar", "--spring.config.additional-location=file:/opt/kohmar-web/docker.properties"]
