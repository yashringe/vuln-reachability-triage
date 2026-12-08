# syntax=docker/dockerfile:1
FROM maven:3.9-eclipse-temurin-21 AS build
WORKDIR /src
COPY pom.xml .
RUN mvn -B -ntp dependency:go-offline
COPY src ./src
RUN mvn -B -ntp -DskipTests package

FROM eclipse-temurin:21-jre
ARG VERSION=dev
LABEL org.opencontainers.image.title="vuln-reachability-triage" \
      org.opencontainers.image.description="Checks whether a Java application can reach the vulnerable code of its dependencies" \
      org.opencontainers.image.source="https://github.com/yashringe/vuln-reachability-triage" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.version="${VERSION}"
RUN useradd --system --uid 10001 --no-create-home triage
COPY --from=build /src/target/vuln-triage.jar /opt/vuln-triage/vuln-triage.jar
USER 10001
WORKDIR /work
ENTRYPOINT ["java", "-XX:+UseSerialGC", "-jar", "/opt/vuln-triage/vuln-triage.jar"]
CMD ["--help"]
