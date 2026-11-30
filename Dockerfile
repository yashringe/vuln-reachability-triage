# syntax=docker/dockerfile:1
FROM maven:3.10.0-eclipse-temurin-27 AS build
WORKDIR /src
COPY pom.xml .
RUN mvn -B -ntp dependency:go-offline
COPY src ./src
RUN mvn -B -ntp -DskipTests package

FROM eclipse-temurin:21-jre
RUN useradd --system --uid 10001 --no-create-home triage
COPY --from=build /src/target/vuln-triage.jar /opt/vuln-triage/vuln-triage.jar
USER 10001
WORKDIR /work
ENTRYPOINT ["java", "-XX:+UseSerialGC", "-jar", "/opt/vuln-triage/vuln-triage.jar"]
CMD ["--help"]
