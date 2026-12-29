FROM maven:3.10.3-eclipse-temurin-21-noble AS build
WORKDIR /build
COPY pom.xml ./
RUN mvn -q -B dependency:go-offline
COPY src ./src
RUN mvn -q -B package -DskipTests

FROM alpine:latest
RUN apk add --no-cache openjdk21-jre-headless && adduser -S -D -H ledger
COPY --from=build /build/target/partsledger.jar /srv/partsledger.jar
USER ledger
EXPOSE 80
LABEL project=practice-sites
CMD ["java", "-Xms96m", "-Xmx224m", "-XX:MaxMetaspaceSize=128m", "-XX:+UseSerialGC", "-XX:TieredStopAtLevel=1", "-jar", "/srv/partsledger.jar"]
