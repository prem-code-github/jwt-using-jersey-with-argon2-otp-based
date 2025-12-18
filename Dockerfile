FROM maven:3.9.0-eclipse-temurin-17 AS build
WORKDIR /build
COPY pom.xml ./
COPY src ./src
RUN mvn -B -DskipTests package

FROM tomee:10-jre17
RUN rm -rf /usr/local/tomee/webapps/*
COPY --from=build /build/target/LoginAndSignup.war /usr/local/tomee/webapps/LoginAndSignup.war
EXPOSE 8080
CMD ["catalina.sh", "run"]
