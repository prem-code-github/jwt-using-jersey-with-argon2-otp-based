LoginAndSignup - Jakarta EE (TomEE) full project

Structure:
- cloud.devyard.prem.auth: AuthResource, EmailService, JwtService, OtpService
- cloud.devyard.prem.refreshToken: RefreshTokenDao, RefreshTokenEntity
- cloud.devyard.user: JpaUserService, UserDao, UserEntity
- RedisService in cloud.devyard.prem

Important env vars:
- DB_HOST=db
- DB_PORT=3306
- DB_NAME=login
- DB_USER=root
- DB_PASS=root@123
- REDIS_URI=redis://:Password123@<IP/localhost>

Commands:
- Start Postgres, Redis, MailHog: docker-compose up -d
- Build WAR: mvn package
- Run TomEE with WAR or use provided Dockerfile



