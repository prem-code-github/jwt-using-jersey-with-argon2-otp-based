package cloud.devyard.user;

import cloud.devyard.prem.auth.JwtService;
import cloud.devyard.prem.refreshToken.RefreshTokenDao;
import cloud.devyard.prem.refreshToken.RefreshTokenEntity;
import de.mkammerer.argon2.Argon2;
import de.mkammerer.argon2.Argon2Factory;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jws;
import jakarta.ejb.Stateless;
import jakarta.inject.Inject;
import java.io.InputStream;
import java.util.Properties;
import java.security.SecureRandom;
import java.time.LocalDateTime;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.UUID;

@Stateless
public class JpaUserService {

    @Inject
    private UserDao userDao;

    @Inject
    private RefreshTokenDao refreshTokenDao;

    private final JwtService jwtService = new JwtService();

    private final SecureRandom rnd = new SecureRandom();

    private final Properties props = new Properties();
    private final int iterations;
    private final int memory;
    private final int parallelism;

    // ✅ Constructor loads the properties safely
    public JpaUserService() {
        try (InputStream input = getClass().getClassLoader().getResourceAsStream("security.properties")) {
            if (input == null) {
                throw new IllegalStateException("security.properties not found in classpath");
            }
            props.load(input);
            iterations = Integer.parseInt(props.getProperty("argon2.iterations"));
            memory = Integer.parseInt(props.getProperty("argon2.memory"));
            parallelism = Integer.parseInt(props.getProperty("argon2.parallelism"));
        } catch (Exception e) {
            throw new RuntimeException("Failed to load security.properties", e);
        }
    }

    public boolean exists(String email) {
        return userDao.findByEmail(email) != null;
    }

    public UserEntity getIdByMail(String email) {
        return userDao.findByEmail(email);
    }

    public UserEntity updatePassword(String email, String newPassword) {
        if (email == null || newPassword == null) {
            throw new IllegalArgumentException("Email or password cannot be null or empty");
        }
        email = email.toLowerCase();
        Argon2 argon2 = Argon2Factory.create();
        char[] passwordChars = newPassword.toCharArray();
        try {
            String hashedPassword = argon2.hash(iterations, memory, parallelism, passwordChars);
            String base64EncodedHash = Base64.getEncoder().encodeToString(hashedPassword.getBytes());
            UserEntity user = userDao.findByEmail(email);
            user.setPasswordHash(base64EncodedHash);
            return userDao.update(user);
        } catch (Exception e) {
            e.printStackTrace();
            throw new RuntimeException("Error while creating pending user", e);  // Rethrow as a runtime exception
        } finally {
            // Wipe sensitive data from memory
            argon2.wipeArray(passwordChars);
        }

    }

    public UserEntity createPendingUser(String email, String plainPassword) {
        if (email == null || plainPassword == null || email.isEmpty() || plainPassword.isEmpty()) {
            throw new IllegalArgumentException("Email or password cannot be null or empty");
        }
        email = email.toLowerCase();
        Argon2 argon2 = Argon2Factory.create();
        char[] passwordChars = plainPassword.toCharArray();
        try {
            String hashedPassword = argon2.hash(2, 65536, 1, passwordChars);
            String base64EncodedHash = Base64.getEncoder().encodeToString(hashedPassword.getBytes());
            UserEntity newUser = new UserEntity();
            newUser.setEmail(email);
            newUser.setPasswordHash(base64EncodedHash);  // Store the Base64-encoded hash
            newUser.setVerified(false);  // Assuming the user is not verified during registration
            return userDao.create(newUser);
        } catch (Exception e) {
            e.printStackTrace();
            throw new RuntimeException("Error while creating pending user", e);  // Rethrow as a runtime exception
        } finally {
            // Wipe sensitive data from memory
            argon2.wipeArray(passwordChars);
        }
    }

    public void markVerifiedByEmail(String email) {
        UserEntity u = userDao.findByEmail(email.toLowerCase());
        if (u != null) {
            u.setVerified(true);
            userDao.update(u);
        }
    }

    public void markVerifiedById(Long id) {
        UserEntity u = userDao.findById(id);
        if (u != null) {
            u.setVerified(true);
            userDao.update(u);
        }
    }

    public UserEntity validateCredentials(String email, String password) {
        if (email == null || password == null) {
            return null;
        }

        UserEntity user = userDao.findByEmail(email.toLowerCase());
        if (user == null) {
            return null;
        }
        Argon2 argon2 = Argon2Factory.create();
        char[] passwordChars = password.toCharArray();
        try {
            byte[] decodedHashBytes = Base64.getDecoder().decode(user.getPasswordHash());
            String decodedHashString = new String(decodedHashBytes);
            boolean isPasswordValid = argon2.verify(decodedHashString, new String(passwordChars));
            return isPasswordValid ? user : null;
        } catch (Exception e) {
            e.printStackTrace();
            return null;
        } finally {
            argon2.wipeArray(passwordChars);  // Clear the password char array
        }
    }

    public String issueRefreshToken(Long userId, long expiryMinutes) {
        UserEntity user = userDao.findById(userId);
        if (user == null) {
            throw new IllegalArgumentException("user not found");
        }

        String tokenId = UUID.randomUUID().toString();
        byte[] b = new byte[32];
        rnd.nextBytes(b);
        String secret = Base64.getUrlEncoder().withoutPadding().encodeToString(b);

        Argon2 argon2 = Argon2Factory.create();
        char[] password = secret.toCharArray();
        String secretHash = argon2.hash(iterations, memory, parallelism, password);
        argon2.wipeArray(password);

        RefreshTokenEntity rt = new RefreshTokenEntity();
        rt.setTokenId(tokenId);
        rt.setSecretHash(secretHash);
        rt.setUser(user);
        rt.setIssuedAt(LocalDateTime.now());
        rt.setExpiresAt(LocalDateTime.now().plus(expiryMinutes, ChronoUnit.MINUTES));
        rt.setRevoked(false);

        refreshTokenDao.create(rt);

        return tokenId + "." + secret;
    }

    public UserEntity validateRefreshToken(String rawToken) {
        if (rawToken == null) {
            return null;
        }
        String[] parts = rawToken.split("\\.", 2);
        if (parts.length != 2) {
            return null;
        }
        String tokenId = parts[0];
        String secret = parts[1];

        RefreshTokenEntity rt = refreshTokenDao.findByTokenId(tokenId);
        if (rt == null || rt.isRevoked() || rt.getExpiresAt().isBefore(LocalDateTime.now())) {
            return null;
        }

        Argon2 argon2 = Argon2Factory.create();
        char[] charSecret = secret.toCharArray();
        boolean valid = argon2.verify(rt.getSecretHash(), charSecret);

        if (!valid) {
            rt.setRevoked(true);
            refreshTokenDao.update(rt);
            return null;
        }

        return rt.getUser();
    }

    public void revokeRefreshTokenByTokenId(String tokenId) {
        RefreshTokenEntity rt = refreshTokenDao.findByTokenId(tokenId);
        if (rt != null) {
            rt.setRevoked(true);
            refreshTokenDao.update(rt);
        }
    }

    public String rotateRefreshToken(String rawToken, long expiryMinutes) {
        String[] parts = rawToken.split("\\.", 2);
        if (parts.length != 2) {
            return null;
        }
        String tokenId = parts[0];

        RefreshTokenEntity rt = refreshTokenDao.findByTokenId(tokenId);
        if (rt == null) {
            return null;
        }

        rt.setRevoked(true);
        refreshTokenDao.update(rt);

        return issueRefreshToken(rt.getUser().getId(), expiryMinutes);
    }

    public boolean changePassword(String accessToken, String oldPassword, String newPassword) {
        try {
            Jws<Claims> claims = jwtService.parseToken(accessToken);
            Long userId = Long.parseLong(claims.getBody().getSubject());

            UserEntity user = userDao.findById(userId);
            if (user == null) {
                return false;
            }
            Argon2 argon2 = Argon2Factory.create();
            try {
                String storedHash = new String(Base64.getDecoder().decode(user.getPasswordHash()));
                if (!argon2.verify(storedHash, oldPassword.toCharArray())) {
                    return false;
                }
                updatePassword(user.getEmail(), newPassword);
                return true;
            } finally {
                argon2.wipeArray(oldPassword.toCharArray());
                argon2.wipeArray(newPassword.toCharArray());
            }
        } catch (Exception e) {
            e.printStackTrace();
            return false; 
        }
    }
}
