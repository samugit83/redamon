FROM maven:3.9-eclipse-temurin-21 AS build
WORKDIR /b
COPY pom.xml /b/
RUN mvn -q -B dependency:copy-dependencies -DoutputDirectory=/b/lib
COPY src /b/src
RUN javac -cp 'lib/*' -d classes src/*.java

FROM eclipse-temurin:21-jre
WORKDIR /srv
COPY --from=build /b/lib /srv/lib
COPY --from=build /b/classes /srv/classes
EXPOSE 80
CMD ["java", "-Xmx160m", "-cp", "/srv/classes:/srv/lib/*", "Server"]
